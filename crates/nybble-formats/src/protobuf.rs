use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{read_u32_le, read_u64_le, read_vec_bounded};

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    parse_message(source, ids, limits, 0, source.len(), 0)
}

pub(crate) fn parse_message(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    start: u64,
    end: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let mut nodes = Vec::new();
    let max_end = end.min(source.len());
    let mut off = start;
    let mut count = 0usize;

    while off < max_end && count < limits.max_nodes_per_expand {
        let Some((tag, tag_len)) = read_varint(source, off, max_end) else {
            nodes.push(StructureNode::leaf(
                ids,
                "Truncated Tag",
                format!("{} B", max_end - off),
                off,
                max_end - off,
                ColorTag::Footer,
                depth,
            ));
            break;
        };

        let wire_type = (tag & 0x07) as u8;
        let field_num = tag >> 3;
        if field_num == 0 || wire_type > 5 {
            nodes.push(StructureNode::leaf(
                ids,
                "Invalid Wire Tag",
                format!("field={field_num}, wire={wire_type}"),
                off,
                max_end - off,
                ColorTag::Footer,
                depth,
            ));
            break;
        }

        let val_start = off.saturating_add(tag_len);
        match wire_type {
            0 => {
                let Some((val, vlen)) = read_varint(source, val_start, max_end) else {
                    nodes.push(StructureNode::leaf(
                        ids,
                        format!("Field #{field_num} (Truncated Varint)"),
                        format!("{} B", max_end - off),
                        off,
                        max_end - off,
                        ColorTag::Footer,
                        depth,
                    ));
                    break;
                };
                let zigzag = ((val >> 1) as i64) ^ (-((val & 1) as i64));
                let summary = if zigzag < 0 {
                    format!("varint={val} (sint={zigzag})")
                } else {
                    format!("varint={val} (0x{val:X})")
                };
                let total = tag_len.saturating_add(vlen);
                nodes.push(StructureNode::leaf(
                    ids,
                    format!("Field #{field_num} (Varint)"),
                    summary,
                    off,
                    total,
                    ColorTag::Metadata,
                    depth,
                ));
                off = off.saturating_add(total);
            }
            1 => {
                if max_end.saturating_sub(val_start) < 8 {
                    nodes.push(StructureNode::leaf(
                        ids,
                        format!("Field #{field_num} (Truncated I64)"),
                        format!("{} B", max_end - off),
                        off,
                        max_end - off,
                        ColorTag::Footer,
                        depth,
                    ));
                    break;
                }
                let raw = read_u64_le(source, val_start).unwrap_or(0);
                let as_f64 = f64::from_bits(raw);
                let total = tag_len + 8;
                nodes.push(StructureNode::leaf(
                    ids,
                    format!("Field #{field_num} (Fixed64)"),
                    format!("u64={raw} (0x{raw:016X}, f64={as_f64:.4})"),
                    off,
                    total,
                    ColorTag::Table,
                    depth,
                ));
                off = off.saturating_add(total);
            }
            2 => {
                let Some((len_val, len_bytes)) = read_varint(source, val_start, max_end) else {
                    nodes.push(StructureNode::leaf(
                        ids,
                        format!("Field #{field_num} (Truncated Len)"),
                        format!("{} B", max_end - off),
                        off,
                        max_end - off,
                        ColorTag::Footer,
                        depth,
                    ));
                    break;
                };
                let payload_start = val_start.saturating_add(len_bytes);
                let avail = max_end.saturating_sub(payload_start);
                let actual_len = len_val.min(avail);
                let truncated = len_val > avail;
                let total = tag_len.saturating_add(len_bytes).saturating_add(actual_len);
                let payload_end = payload_start.saturating_add(actual_len);

                let nested = !truncated
                    && actual_len >= 2
                    && depth < limits.max_depth
                    && looks_like_protobuf_message(source, payload_start, payload_end);
                let text_preview = if !truncated && actual_len > 0 && actual_len <= 128 {
                    try_utf8_preview(source, payload_start, actual_len as usize)
                } else {
                    None
                };

                let trunc_note = if truncated { " (truncated)" } else { "" };
                let summary = match (text_preview, nested) {
                    (Some(s), true) => {
                        format!("\"{s}\" or embedded message ({len_val} B){trunc_note}")
                    }
                    (Some(s), false) => format!("\"{s}\" ({len_val} B){trunc_note}"),
                    (None, true) => format!("embedded message? ({len_val} B){trunc_note}"),
                    (None, false) => format!("{len_val} B{trunc_note}"),
                };

                if nested {
                    nodes.push(StructureNode::lazy(
                        ids,
                        format!("Field #{field_num} (Bytes / Message)"),
                        summary,
                        off,
                        total,
                        ColorTag::Directory,
                        depth,
                        ExpandToken::ProtobufMessage {
                            start: payload_start,
                            end: payload_end,
                        },
                    ));
                } else {
                    nodes.push(StructureNode::leaf(
                        ids,
                        format!("Field #{field_num} (Length-Delimited)"),
                        summary,
                        off,
                        total,
                        ColorTag::Payload,
                        depth,
                    ));
                }
                off = off.saturating_add(total);
                if truncated {
                    break;
                }
            }
            3 => {
                nodes.push(StructureNode::leaf(
                    ids,
                    format!("Field #{field_num} (Start Group)"),
                    "wire=3",
                    off,
                    tag_len,
                    ColorTag::Header,
                    depth,
                ));
                off = off.saturating_add(tag_len);
            }
            4 => {
                nodes.push(StructureNode::leaf(
                    ids,
                    format!("Field #{field_num} (End Group)"),
                    "wire=4",
                    off,
                    tag_len,
                    ColorTag::Footer,
                    depth,
                ));
                off = off.saturating_add(tag_len);
            }
            5 => {
                if max_end.saturating_sub(val_start) < 4 {
                    nodes.push(StructureNode::leaf(
                        ids,
                        format!("Field #{field_num} (Truncated I32)"),
                        format!("{} B", max_end - off),
                        off,
                        max_end - off,
                        ColorTag::Footer,
                        depth,
                    ));
                    break;
                }
                let raw = read_u32_le(source, val_start).unwrap_or(0);
                let as_f32 = f32::from_bits(raw);
                let total = tag_len + 4;
                nodes.push(StructureNode::leaf(
                    ids,
                    format!("Field #{field_num} (Fixed32)"),
                    format!("u32={raw} (0x{raw:08X}, f32={as_f32:.4})"),
                    off,
                    total,
                    ColorTag::Table,
                    depth,
                ));
                off = off.saturating_add(total);
            }
            _ => break,
        }
        count += 1;
    }

    nodes
}

fn looks_like_protobuf_message(source: &dyn ByteSource, start: u64, end: u64) -> bool {
    let mut off = start;
    let mut fields = 0usize;
    let mut group_depth = 0usize;
    while off < end && fields < 16 {
        let Some((tag, tlen)) = read_varint(source, off, end) else {
            return false;
        };
        let wire_type = (tag & 0x07) as u8;
        let field_num = tag >> 3;
        if field_num == 0 || field_num > 536_870_911 || wire_type > 5 {
            return false;
        }
        let val_start = off + tlen;
        match wire_type {
            0 => {
                let Some((_, vlen)) = read_varint(source, val_start, end) else {
                    return false;
                };
                off = val_start + vlen;
            }
            1 => {
                if end.saturating_sub(val_start) < 8 {
                    return false;
                }
                off = val_start + 8;
            }
            2 => {
                let Some((lval, llen)) = read_varint(source, val_start, end) else {
                    return false;
                };
                let pstart = val_start + llen;
                if lval > end - pstart {
                    return false;
                }
                off = pstart + lval;
            }
            3 => {
                group_depth += 1;
                off = val_start;
            }
            4 => {
                if group_depth == 0 {
                    return false;
                }
                group_depth -= 1;
                off = val_start;
            }
            5 => {
                if end.saturating_sub(val_start) < 4 {
                    return false;
                }
                off = val_start + 4;
            }
            _ => return false,
        }
        fields += 1;
    }
    fields >= 1 && ((off == end && group_depth == 0) || fields == 16)
}

fn try_utf8_preview(source: &dyn ByteSource, offset: u64, len: usize) -> Option<String> {
    let bytes = read_vec_bounded(source, offset, len)?;
    if bytes.len() != len {
        return None;
    }
    let s = std::str::from_utf8(&bytes).ok()?;
    if !s.chars().all(|c| !c.is_control()) {
        return None;
    }
    let truncated: String = s.chars().take(40).collect();
    if s.chars().count() > 40 {
        Some(format!("{truncated}..."))
    } else {
        Some(truncated)
    }
}

fn read_varint(source: &dyn ByteSource, offset: u64, max_end: u64) -> Option<(u64, u64)> {
    let avail = max_end.saturating_sub(offset).min(10) as usize;
    if avail == 0 {
        return None;
    }
    let buf = read_vec_bounded(source, offset, avail)?;
    let mut val = 0u64;
    let mut shift = 0u32;
    for (idx, &byte) in buf.iter().enumerate() {
        if idx == 9 && byte > 1 {
            return None;
        }
        val |= ((byte & 0x7F) as u64) << shift;
        if (byte & 0x80) == 0 {
            return Some((val, (idx + 1) as u64));
        }
        shift += 7;
    }
    None
}
