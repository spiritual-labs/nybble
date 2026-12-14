use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{read_bytes, read_u16_be, read_vec_bounded};

const MAX_SOS_SCAN_BYTES: u64 = 16 * 1024 * 1024;
const SOS_CHUNK_SIZE: usize = 64 * 1024;

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let mut nodes = Vec::new();
    let len = source.len();
    if len < 2 {
        return nodes;
    }

    nodes.push(StructureNode::leaf(
        ids,
        "SOI (Start of Image)",
        "FF D8",
        0,
        2,
        ColorTag::Signature,
        0,
    ));

    let mut off = 2u64;
    let mut count = 0usize;
    while off < len && count < limits.max_nodes_per_expand {
        // Find next 0xFF marker prefix (skip at most 64 fill/junk bytes before stopping cleanly)
        let mut fill_skips = 0usize;
        while off < len && fill_skips < 64 {
            match read_bytes::<1>(source, off) {
                Some([0xFF]) => break,
                Some(_) => {
                    off += 1;
                    fill_skips += 1;
                }
                None => return nodes,
            }
        }
        // Skip extra repeated 0xFF padding bytes
        let mut ff_run = 0usize;
        while off + 1 < len && ff_run < 64 && read_bytes::<2>(source, off) == Some([0xFF, 0xFF]) {
            off += 1;
            ff_run += 1;
        }
        let Some([first, marker]) = read_bytes::<2>(source, off) else {
            break;
        };
        if first != 0xFF || marker == 0x00 || marker == 0xFF {
            break;
        }

        // Standalone markers with no 16-bit length field
        if marker == 0xD9 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            let (title, color) = marker_meta(marker);
            nodes.push(StructureNode::leaf(
                ids,
                title,
                format!("FF {marker:02X}"),
                off,
                2,
                color,
                0,
            ));
            off += 2;
            count += 1;
            if marker == 0xD9 {
                break;
            }
            continue;
        }

        let Some(raw_seg_len) = read_u16_be(source, off + 2) else {
            nodes.push(StructureNode::leaf(
                ids,
                format!("Truncated Marker (0x{marker:02X})"),
                format!("{} B", len - off),
                off,
                len - off,
                ColorTag::Footer,
                0,
            ));
            break;
        };

        if raw_seg_len < 2 {
            nodes.push(StructureNode::leaf(
                ids,
                format!("Invalid Marker (0x{marker:02X})"),
                format!("len={raw_seg_len} < 2"),
                off,
                4.min(len - off),
                ColorTag::Footer,
                0,
            ));
            break;
        }

        let wanted_total = 2u64.saturating_add(raw_seg_len as u64);
        let avail = len - off;
        let actual_total = wanted_total.min(avail);
        let truncated = wanted_total > avail;
        let actual_seg_len = actual_total.saturating_sub(2);
        let (title, color) = marker_meta(marker);
        let detail = build_segment_preview(source, off, marker, actual_seg_len, truncated);

        nodes.push(StructureNode::lazy(
            ids,
            title,
            detail,
            off,
            actual_total,
            color,
            0,
            ExpandToken::JpegSegment {
                offset: off,
                marker,
                seg_len: actual_seg_len,
            },
        ));

        off = off.saturating_add(actual_total);
        count += 1;
        if truncated {
            break;
        }

        if marker == 0xDA && off < len && count < limits.max_nodes_per_expand {
            let scan_end = find_scan_end(source, off, len);
            let scan_len = scan_end.saturating_sub(off);
            if scan_len > 0 {
                nodes.push(StructureNode::leaf(
                    ids,
                    "Entropy-Coded Scan Data",
                    format!("{scan_len} B"),
                    off,
                    scan_len,
                    ColorTag::Payload,
                    0,
                ));
                off = scan_end;
                count += 1;
            }
        }
    }

    nodes
}

pub(crate) fn expand_segment(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    offset: u64,
    marker: u8,
    seg_len: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let mut children = Vec::new();
    children.push(StructureNode::leaf(
        ids,
        "Marker",
        format!("FF {marker:02X} ({})", marker_meta(marker).0),
        offset,
        2,
        ColorTag::Signature,
        depth,
    ));
    if seg_len >= 2 {
        children.push(StructureNode::leaf(
            ids,
            "Segment Length",
            format!("{seg_len} B (incl. 2 B length)"),
            offset + 2,
            2,
            ColorTag::Header,
            depth,
        ));
    }

    let body_start = offset + 4;
    let body_len = seg_len.saturating_sub(2);
    if body_len == 0 {
        return children;
    }

    if matches!(marker, 0xC0..=0xC3) && body_len >= 6 {
        let prec = read_bytes::<1>(source, body_start)
            .map(|b| b[0])
            .unwrap_or(0);
        let h = read_u16_be(source, body_start + 1).unwrap_or(0);
        let w = read_u16_be(source, body_start + 3).unwrap_or(0);
        let comps = read_bytes::<1>(source, body_start + 5)
            .map(|b| b[0])
            .unwrap_or(0);
        children.push(StructureNode::leaf(
            ids,
            "Sample Precision",
            format!("{prec}-bit"),
            body_start,
            1,
            ColorTag::Metadata,
            depth,
        ));
        children.push(StructureNode::leaf(
            ids,
            "Dimensions",
            format!("{w}x{h} px"),
            body_start + 1,
            4,
            ColorTag::Header,
            depth,
        ));
        children.push(StructureNode::leaf(
            ids,
            "Components",
            format!("{comps} channel(s)"),
            body_start + 5,
            1,
            ColorTag::Table,
            depth,
        ));
        if body_len > 6 {
            children.push(StructureNode::leaf(
                ids,
                "Component Specs",
                format!("{} B", body_len - 6),
                body_start + 6,
                body_len - 6,
                ColorTag::Payload,
                depth,
            ));
        }
    } else if marker == 0xDD && body_len >= 2 {
        let dri = read_u16_be(source, body_start).unwrap_or(0);
        children.push(StructureNode::leaf(
            ids,
            "Restart Interval",
            format!("{dri} MCU(s)"),
            body_start,
            2,
            ColorTag::Metadata,
            depth,
        ));
    } else if (0xE0..=0xEF).contains(&marker) {
        let tag = read_app_ident(source, body_start, body_len);
        let summary = if let Some(ident) = tag {
            format!("\"{ident}\" ({body_len} B)")
        } else {
            format!("{body_len} B")
        };
        children.push(StructureNode::leaf(
            ids,
            "APP Payload",
            summary,
            body_start,
            body_len,
            ColorTag::Metadata,
            depth,
        ));
    } else {
        children.push(StructureNode::leaf(
            ids,
            "Segment Payload",
            format!("{body_len} B"),
            body_start,
            body_len,
            ColorTag::Payload,
            depth,
        ));
    }

    children
}

fn find_scan_end(source: &dyn ByteSource, start: u64, file_len: u64) -> u64 {
    let scan_limit = start.saturating_add(MAX_SOS_SCAN_BYTES).min(file_len);
    let mut pos = start;
    while pos < scan_limit {
        let to_read = (scan_limit - pos).min(SOS_CHUNK_SIZE as u64) as usize;
        let Some(chunk) = read_vec_bounded(source, pos, to_read) else {
            break;
        };
        if chunk.is_empty() {
            break;
        }
        let mut i = 0usize;
        while i < chunk.len() {
            if chunk[i] == 0xFF {
                let next_byte = if i + 1 < chunk.len() {
                    Some(chunk[i + 1])
                } else {
                    read_bytes::<1>(source, pos + i as u64 + 1).map(|b| b[0])
                };
                if let Some(m) = next_byte
                    && m != 0x00
                    && m != 0xFF
                    && !(0xD0..=0xD7).contains(&m)
                {
                    return pos + i as u64;
                }
            }
            i += 1;
        }
        pos += chunk.len() as u64;
    }
    if file_len >= start + 2 && read_bytes::<2>(source, file_len - 2) == Some([0xFF, 0xD9]) {
        return file_len - 2;
    }
    file_len
}

fn build_segment_preview(
    source: &dyn ByteSource,
    offset: u64,
    marker: u8,
    seg_len: u64,
    truncated: bool,
) -> String {
    let body_start = offset + 4;
    let body_len = seg_len.saturating_sub(2);
    let trunc = if truncated { " (truncated)" } else { "" };

    if matches!(marker, 0xC0..=0xC3) && body_len >= 6 {
        let prec = read_bytes::<1>(source, body_start)
            .map(|b| b[0])
            .unwrap_or(0);
        let h = read_u16_be(source, body_start + 1).unwrap_or(0);
        let w = read_u16_be(source, body_start + 3).unwrap_or(0);
        let comps = read_bytes::<1>(source, body_start + 5)
            .map(|b| b[0])
            .unwrap_or(0);
        return format!("{w}x{h}, {prec}-bit, {comps} ch{trunc}");
    }

    if (0xE0..=0xEF).contains(&marker)
        && let Some(ident) = read_app_ident(source, body_start, body_len)
    {
        return format!("{ident}, {seg_len} B{trunc}");
    }

    format!("FF {marker:02X}, {seg_len} B{trunc}")
}

fn read_app_ident(source: &dyn ByteSource, offset: u64, len: u64) -> Option<String> {
    let raw = read_vec_bounded(source, offset, len.min(32) as usize)?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let slice = &raw[..end];
    if slice.len() >= 3 && slice.iter().all(|b| b.is_ascii_graphic() || *b == b' ') {
        Some(String::from_utf8_lossy(slice).into_owned())
    } else {
        None
    }
}

fn marker_meta(marker: u8) -> (&'static str, ColorTag) {
    match marker {
        0xC0 => ("SOF0 (Baseline DCT)", ColorTag::Header),
        0xC1 => ("SOF1 (Extended DCT)", ColorTag::Header),
        0xC2 => ("SOF2 (Progressive DCT)", ColorTag::Header),
        0xC3 => ("SOF3 (Lossless)", ColorTag::Header),
        0xC4 => ("DHT (Huffman Table)", ColorTag::Table),
        0xD8 => ("SOI (Start of Image)", ColorTag::Signature),
        0xD9 => ("EOI (End of Image)", ColorTag::Footer),
        0xDA => ("SOS (Start of Scan)", ColorTag::Directory),
        0xDB => ("DQT (Quantization Table)", ColorTag::Table),
        0xDD => ("DRI (Restart Interval)", ColorTag::Metadata),
        0xE0 => ("APP0 (JFIF)", ColorTag::Metadata),
        0xE1 => ("APP1 (Exif/XMP)", ColorTag::Metadata),
        0xE2..=0xEF => ("APPn Metadata", ColorTag::Metadata),
        0xFE => ("COM (Comment)", ColorTag::Metadata),
        _ => ("JPEG Segment", ColorTag::Metadata),
    }
}
