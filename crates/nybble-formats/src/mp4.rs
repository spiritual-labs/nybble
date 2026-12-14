use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{format_ascii_fixed, read_bytes, read_u32_be, read_u64_be, read_vec_bounded};

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    parse_boxes(source, ids, limits, 0, source.len(), 0)
}

pub(crate) fn parse_boxes(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    start: u64,
    end: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let limit_end = end.min(source.len());
    let mut cursor = start;
    let mut nodes = Vec::new();

    while cursor.checked_add(8).is_some_and(|e| e <= limit_end)
        && nodes.len() < limits.max_nodes_per_expand
    {
        let Some(hdr) = read_bytes::<8>(source, cursor) else {
            break;
        };
        let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
        let box_type = [hdr[4], hdr[5], hdr[6], hdr[7]];
        let type_name = format_ascii_fixed(&box_type);

        let (hdr_len, box_size) = if size32 == 1 {
            let Some(large_off) = cursor.checked_add(8) else {
                break;
            };
            let Some(large) = read_u64_be(source, large_off) else {
                break;
            };
            (16u64, large)
        } else if size32 == 0 {
            (8u64, limit_end - cursor)
        } else {
            (8u64, size32)
        };

        if box_size < hdr_len {
            break;
        }
        let avail = box_size.min(limit_end - cursor);
        let Some(box_end) = cursor.checked_add(avail) else {
            break;
        };

        if is_container_box(&box_type) {
            let base_child = cursor.saturating_add(hdr_len);
            let child_start = if &box_type == b"meta" {
                if base_child
                    .checked_add(4)
                    .is_some_and(|p| looks_like_child_box(source, p, box_end))
                {
                    base_child + 4
                } else if looks_like_child_box(source, base_child, box_end) {
                    base_child
                } else if base_child.checked_add(4).is_some_and(|p| p <= box_end) {
                    base_child + 4
                } else {
                    base_child
                }
            } else {
                base_child
            };
            if child_start < box_end {
                nodes.push(StructureNode::lazy(
                    ids,
                    type_name,
                    format!("{avail} B container"),
                    cursor,
                    avail,
                    ColorTag::Directory,
                    depth,
                    ExpandToken::Mp4Container {
                        start: child_start,
                        end: box_end,
                    },
                ));
            } else {
                nodes.push(StructureNode::leaf(
                    ids,
                    type_name,
                    format!("{avail} B"),
                    cursor,
                    avail,
                    ColorTag::Directory,
                    depth,
                ));
            }
        } else if matches!(&box_type, b"ftyp" | b"mvhd" | b"tkhd" | b"mdhd") {
            let summary = summarize_leaf_box(source, cursor, hdr_len, avail, &box_type);
            let color = if &box_type == b"ftyp" {
                ColorTag::Signature
            } else {
                ColorTag::Header
            };
            nodes.push(StructureNode::lazy(
                ids,
                type_name,
                summary,
                cursor,
                avail,
                color,
                depth,
                ExpandToken::Mp4LeafBox {
                    offset: cursor,
                    header_len: hdr_len,
                    box_size: avail,
                    box_type,
                },
            ));
        } else {
            let color = if &box_type == b"mdat" {
                ColorTag::Payload
            } else {
                ColorTag::Metadata
            };
            nodes.push(StructureNode::leaf(
                ids,
                type_name,
                format!("{avail} B"),
                cursor,
                avail,
                color,
                depth,
            ));
        }

        if box_end <= cursor {
            break;
        }
        cursor = box_end;
    }

    nodes
}

pub(crate) fn expand_leaf_box(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    offset: u64,
    header_len: u64,
    box_size: u64,
    box_type: [u8; 4],
    depth: usize,
) -> Vec<StructureNode> {
    let box_end = offset.saturating_add(box_size).min(source.len());
    let size_summary = if header_len == 16 {
        "1 (64-bit extended)".to_owned()
    } else {
        format!("{box_size} bytes")
    };
    let mut children = vec![StructureNode::leaf(
        ids,
        "Box Size",
        size_summary,
        offset,
        4,
        ColorTag::Header,
        depth,
    )];
    if let Some(type_off) = offset.checked_add(4)
        && type_off.checked_add(4).is_some_and(|e| e <= box_end)
    {
        children.push(StructureNode::leaf(
            ids,
            "Box Type",
            format_ascii_fixed(&box_type),
            type_off,
            4,
            ColorTag::Header,
            depth,
        ));
    }
    if header_len == 16
        && let Some(large_off) = offset.checked_add(8)
        && large_off.checked_add(8).is_some_and(|e| e <= box_end)
    {
        children.push(StructureNode::leaf(
            ids,
            "Large Size",
            format!("{box_size} bytes"),
            large_off,
            8,
            ColorTag::Header,
            depth,
        ));
    }

    let Some(payload_off) = offset.checked_add(header_len) else {
        return children;
    };
    if payload_off >= box_end {
        return children;
    }

    match &box_type {
        b"ftyp" => {
            if payload_off.checked_add(4).is_some_and(|e| e <= box_end)
                && let Some(brand) = read_bytes::<4>(source, payload_off)
            {
                children.push(StructureNode::leaf(
                    ids,
                    "Major Brand",
                    format_ascii_fixed(&brand),
                    payload_off,
                    4,
                    ColorTag::Signature,
                    depth,
                ));
            }
            if let Some(minor_off) = payload_off.checked_add(4)
                && minor_off.checked_add(4).is_some_and(|e| e <= box_end)
                && let Some(minor) = read_u32_be(source, minor_off)
            {
                children.push(StructureNode::leaf(
                    ids,
                    "Minor Version",
                    format!("{minor}"),
                    minor_off,
                    4,
                    ColorTag::Metadata,
                    depth,
                ));
            }
            if let Some(compat_off) = payload_off.checked_add(8)
                && compat_off < box_end
            {
                let compat_len = (box_end - compat_off).min(64);
                if let Some(raw) = read_vec_bounded(source, compat_off, compat_len as usize) {
                    let brands: Vec<String> = raw
                        .as_chunks::<4>()
                        .0
                        .iter()
                        .map(|c| format_ascii_fixed(c))
                        .collect();
                    children.push(StructureNode::leaf(
                        ids,
                        "Compatible Brands",
                        brands.join(", "),
                        compat_off,
                        box_end - compat_off,
                        ColorTag::Metadata,
                        depth,
                    ));
                }
            }
        }
        b"mvhd" | b"mdhd" => {
            if let Some(ver) = read_bytes::<1>(source, payload_off).map(|b| b[0]) {
                children.push(StructureNode::leaf(
                    ids,
                    "Version",
                    format!("{ver}"),
                    payload_off,
                    1,
                    ColorTag::Metadata,
                    depth,
                ));
                let (ts_rel, dur_rel, dur_len) = if ver == 1 {
                    (20u64, 24u64, 8u64)
                } else {
                    (12u64, 16u64, 4u64)
                };
                if let Some(ts_off) = payload_off.checked_add(ts_rel)
                    && ts_off.checked_add(4).is_some_and(|e| e <= box_end)
                    && let Some(ts) = read_u32_be(source, ts_off)
                {
                    children.push(StructureNode::leaf(
                        ids,
                        "Timescale",
                        format!("{ts} Hz"),
                        ts_off,
                        4,
                        ColorTag::Metadata,
                        depth,
                    ));
                }
                if let Some(dur_off) = payload_off.checked_add(dur_rel)
                    && dur_off.checked_add(dur_len).is_some_and(|e| e <= box_end)
                {
                    let dur = if dur_len == 8 {
                        read_u64_be(source, dur_off).unwrap_or(0)
                    } else {
                        read_u32_be(source, dur_off).unwrap_or(0) as u64
                    };
                    children.push(StructureNode::leaf(
                        ids,
                        "Duration",
                        format!("{dur} units"),
                        dur_off,
                        dur_len,
                        ColorTag::Metadata,
                        depth,
                    ));
                }
            }
        }
        b"tkhd" => {
            if let Some(ver) = read_bytes::<1>(source, payload_off).map(|b| b[0]) {
                let id_rel = if ver == 1 { 20u64 } else { 12u64 };
                if let Some(id_off) = payload_off.checked_add(id_rel)
                    && id_off.checked_add(4).is_some_and(|e| e <= box_end)
                    && let Some(track_id) = read_u32_be(source, id_off)
                {
                    children.push(StructureNode::leaf(
                        ids,
                        "Track ID",
                        format!("{track_id}"),
                        id_off,
                        4,
                        ColorTag::Metadata,
                        depth,
                    ));
                }
            }
        }
        _ => {}
    }

    children
}

fn summarize_leaf_box(
    source: &dyn ByteSource,
    offset: u64,
    header_len: u64,
    box_size: u64,
    box_type: &[u8; 4],
) -> String {
    if box_type == b"ftyp"
        && let Some(payload_off) = offset.checked_add(header_len)
        && box_size >= header_len.saturating_add(4)
        && let Some(major) = read_bytes::<4>(source, payload_off)
    {
        return format!("brand '{}', {box_size} B", format_ascii_fixed(&major));
    }
    format!("{box_size} B")
}

fn looks_like_child_box(source: &dyn ByteSource, pos: u64, container_end: u64) -> bool {
    if !pos.checked_add(8).is_some_and(|e| e <= container_end) {
        return false;
    }
    let Some(hdr) = read_bytes::<8>(source, pos) else {
        return false;
    };
    if !hdr[4..8].iter().all(|&b| (0x20..=0x7E).contains(&b)) {
        return false;
    }
    let size32 = u32::from_be_bytes([hdr[0], hdr[1], hdr[2], hdr[3]]) as u64;
    let (min_hdr, box_len) = if size32 == 0 {
        (8u64, container_end - pos)
    } else if size32 == 1 {
        let Some(large_off) = pos.checked_add(8) else {
            return false;
        };
        let Some(large) = read_u64_be(source, large_off) else {
            return false;
        };
        (16u64, large)
    } else {
        (8u64, size32)
    };
    box_len >= min_hdr && pos.checked_add(box_len).is_some_and(|e| e <= container_end)
}

fn is_container_box(box_type: &[u8; 4]) -> bool {
    matches!(
        box_type,
        b"moov"
            | b"trak"
            | b"mdia"
            | b"minf"
            | b"stbl"
            | b"edts"
            | b"dinf"
            | b"udta"
            | b"mvex"
            | b"moof"
            | b"traf"
            | b"sinf"
            | b"schi"
            | b"meta"
    )
}
