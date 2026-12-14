use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{read_bytes, read_u32_le, read_vec_bounded};

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let mut nodes = Vec::new();
    let len = source.len();
    if len < 8 {
        return nodes;
    }

    nodes.push(StructureNode::leaf(
        ids,
        "WASM Magic",
        "\\0asm",
        0,
        4,
        ColorTag::Signature,
        0,
    ));

    let version = read_u32_le(source, 4).unwrap_or(0);
    nodes.push(StructureNode::leaf(
        ids,
        "WASM Version",
        format!("v{version}"),
        4,
        4,
        ColorTag::Header,
        0,
    ));

    let mut off = 8u64;
    let mut count = 0usize;
    while off < len && count < limits.max_nodes_per_expand {
        let Some([sec_id]) = read_bytes::<1>(source, off) else {
            break;
        };
        let Some((payload_len, leb_len)) = read_leb128_u32(source, off + 1) else {
            nodes.push(StructureNode::leaf(
                ids,
                format!("Truncated Section ({sec_id})"),
                "Invalid LEB128 section length",
                off,
                len - off,
                ColorTag::Footer,
                0,
            ));
            break;
        };
        let header_len = 1u64 + leb_len;
        let payload_start = off.saturating_add(header_len);
        let avail = len.saturating_sub(payload_start);
        let actual_payload = (payload_len as u64).min(avail);
        let truncated = (payload_len as u64) > avail;
        let total_len = header_len.saturating_add(actual_payload);

        let sec_name = section_name(sec_id);
        let custom_preview = if sec_id == 0 {
            read_custom_section_name(source, payload_start, actual_payload)
                .map(|(n, _)| format!(" \"{n}\""))
                .unwrap_or_default()
        } else {
            String::new()
        };
        let trunc_note = if truncated { " (truncated)" } else { "" };
        let summary = format!("id={sec_id}, {payload_len} B{custom_preview}{trunc_note}");
        let color = if sec_id == 0 {
            ColorTag::Metadata
        } else if sec_id == 10 || sec_id == 11 {
            ColorTag::Payload
        } else if sec_id == 7 || sec_id == 2 {
            ColorTag::Directory
        } else {
            ColorTag::Table
        };

        nodes.push(StructureNode::lazy(
            ids,
            format!("Section {sec_name}"),
            summary,
            off,
            total_len,
            color,
            0,
            ExpandToken::WasmSection {
                section_id: sec_id,
                offset: off,
                header_len,
                payload_len: actual_payload,
            },
        ));

        off = payload_start.saturating_add(actual_payload);
        count += 1;
        if truncated {
            break;
        }
    }

    nodes
}

pub(crate) fn expand_section(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    section_id: u8,
    offset: u64,
    header_len: u64,
    payload_len: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let mut children = Vec::new();
    let leb_len = header_len.saturating_sub(1);
    children.push(StructureNode::leaf(
        ids,
        "Section ID",
        format!("{section_id} ({})", section_name(section_id)),
        offset,
        1,
        ColorTag::Header,
        depth,
    ));
    if leb_len > 0 {
        children.push(StructureNode::leaf(
            ids,
            "Section Size",
            format!("{payload_len} B (LEB128, {leb_len} B)"),
            offset + 1,
            leb_len,
            ColorTag::Metadata,
            depth,
        ));
    }

    let payload_start = offset.saturating_add(header_len);
    let payload_end = payload_start.saturating_add(payload_len);
    if payload_len == 0 {
        return children;
    }

    if section_id == 0 {
        if let Some((name, consumed)) = read_custom_section_name(source, payload_start, payload_len)
        {
            children.push(StructureNode::leaf(
                ids,
                "Custom Name",
                format!("\"{name}\""),
                payload_start,
                consumed,
                ColorTag::Metadata,
                depth,
            ));
            let body_start = payload_start.saturating_add(consumed);
            let body_len = payload_end.saturating_sub(body_start);
            if body_len > 0 {
                children.push(StructureNode::leaf(
                    ids,
                    "Custom Payload",
                    format!("{body_len} B"),
                    body_start,
                    body_len,
                    ColorTag::Payload,
                    depth,
                ));
            }
            return children;
        }
    } else if matches!(section_id, 1..=12)
        && let Some((count, cnt_len)) = read_leb128_u32(source, payload_start)
        && cnt_len <= payload_len
    {
        let label = if matches!(section_id, 8 | 12) {
            "Index / Count"
        } else {
            "Vector Entry Count"
        };
        children.push(StructureNode::leaf(
            ids,
            label,
            format!("{count}"),
            payload_start,
            cnt_len,
            ColorTag::Table,
            depth,
        ));
        let rest_start = payload_start.saturating_add(cnt_len);
        let rest_len = payload_end.saturating_sub(rest_start);
        if rest_len > 0 {
            children.push(StructureNode::leaf(
                ids,
                "Section Entries",
                format!("{rest_len} B"),
                rest_start,
                rest_len,
                ColorTag::Payload,
                depth,
            ));
        }
        return children;
    }

    children.push(StructureNode::leaf(
        ids,
        "Section Payload",
        format!("{payload_len} B"),
        payload_start,
        payload_len,
        ColorTag::Payload,
        depth,
    ));
    children
}

fn read_custom_section_name(
    source: &dyn ByteSource,
    payload_start: u64,
    payload_len: u64,
) -> Option<(String, u64)> {
    let (name_len, leb_len) = read_leb128_u32(source, payload_start)?;
    let name_len_u64 = name_len as u64;
    if leb_len.saturating_add(name_len_u64) > payload_len {
        return None;
    }
    let raw = read_vec_bounded(
        source,
        payload_start + leb_len,
        (name_len as usize).min(256),
    )?;
    let name = String::from_utf8_lossy(&raw).into_owned();
    Some((name, leb_len + name_len_u64))
}

fn read_leb128_u32(source: &dyn ByteSource, offset: u64) -> Option<(u32, u64)> {
    let buf = read_vec_bounded(source, offset, 5)?;
    let mut val = 0u32;
    let mut shift = 0u32;
    for (idx, &byte) in buf.iter().enumerate() {
        if idx == 4 && byte > 0x0F {
            return None;
        }
        val |= ((byte & 0x7F) as u32).checked_shl(shift)?;
        if (byte & 0x80) == 0 {
            return Some((val, (idx + 1) as u64));
        }
        shift += 7;
    }
    None
}

fn section_name(id: u8) -> &'static str {
    match id {
        0 => "Custom",
        1 => "Type",
        2 => "Import",
        3 => "Function",
        4 => "Table",
        5 => "Memory",
        6 => "Global",
        7 => "Export",
        8 => "Start",
        9 => "Element",
        10 => "Code",
        11 => "Data",
        12 => "DataCount",
        _ => "Unknown",
    }
}
