use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{format_ascii_fixed, read_bytes, read_u16_le, read_u32_le, read_vec_bounded};

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let file_len = source.len();
    if file_len < 12 {
        return Vec::new();
    }
    let Some(hdr) = read_bytes::<12>(source, 0) else {
        return Vec::new();
    };
    if &hdr[..4] != b"RIFF" || &hdr[8..12] != b"WAVE" {
        return Vec::new();
    }

    let riff_size = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
    let riff_end = if riff_size < 4 {
        file_len
    } else {
        8u64.saturating_add(riff_size).min(file_len).max(12)
    };
    let header_summary = if riff_size == 0 {
        "WAVE (streamed / 0 B declared)".to_owned()
    } else {
        format!("WAVE ({riff_size} B declared)")
    };

    let mut nodes = vec![StructureNode::leaf(
        ids,
        "RIFF Header",
        header_summary,
        0,
        12,
        ColorTag::Signature,
        0,
    )];

    nodes.extend(parse_chunks(source, ids, limits, 12, riff_end, 0));
    nodes
}

pub(crate) fn parse_chunks(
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
        let tag = [hdr[0], hdr[1], hdr[2], hdr[3]];
        let name = format_ascii_fixed(&tag);
        let chunk_size = u32::from_le_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as u64;
        let padded_size = chunk_size.saturating_add(chunk_size & 1);
        let Some(payload_off) = cursor.checked_add(8) else {
            break;
        };
        let avail_total = 8u64.saturating_add(chunk_size).min(limit_end - cursor);

        match &tag {
            b"fmt " => {
                let summary = if avail_total >= 24 {
                    let fmt_tag = read_u16_le(source, payload_off).unwrap_or(0);
                    let ch = payload_off
                        .checked_add(2)
                        .and_then(|o| read_u16_le(source, o))
                        .unwrap_or(0);
                    let rate = payload_off
                        .checked_add(4)
                        .and_then(|o| read_u32_le(source, o))
                        .unwrap_or(0);
                    let bps = payload_off
                        .checked_add(14)
                        .and_then(|o| read_u16_le(source, o))
                        .unwrap_or(0);
                    format!(
                        "{}, {ch} ch, {rate} Hz, {bps}-bit",
                        wav_format_name(fmt_tag)
                    )
                } else {
                    format!("{chunk_size} B")
                };
                nodes.push(StructureNode::lazy(
                    ids,
                    "fmt ",
                    summary,
                    cursor,
                    avail_total,
                    ColorTag::Header,
                    depth,
                    ExpandToken::WavFmt {
                        offset: cursor,
                        size: avail_total,
                    },
                ));
            }
            b"LIST" => {
                let list_type = read_bytes::<4>(source, payload_off)
                    .map(|b| format_ascii_fixed(&b))
                    .unwrap_or_else(|| "LIST".to_owned());
                let sub_start = payload_off.saturating_add(4);
                let sub_end = payload_off.saturating_add(chunk_size).min(limit_end);
                if sub_start < sub_end {
                    nodes.push(StructureNode::lazy(
                        ids,
                        format!("LIST ({list_type})"),
                        format!("{chunk_size} B"),
                        cursor,
                        avail_total,
                        ColorTag::Directory,
                        depth,
                        ExpandToken::WavList {
                            start: sub_start,
                            end: sub_end,
                        },
                    ));
                } else {
                    nodes.push(StructureNode::leaf(
                        ids,
                        format!("LIST ({list_type})"),
                        format!("{chunk_size} B"),
                        cursor,
                        avail_total,
                        ColorTag::Directory,
                        depth,
                    ));
                }
            }
            b"data" => {
                nodes.push(StructureNode::leaf(
                    ids,
                    "data",
                    format!("{chunk_size} B audio samples"),
                    cursor,
                    avail_total,
                    ColorTag::Payload,
                    depth,
                ));
            }
            _ => {
                let summary = if chunk_size > 0 && chunk_size <= 256 {
                    read_vec_bounded(source, payload_off, chunk_size.min(48) as usize)
                        .map(|v| {
                            let s = format_ascii_fixed(&v);
                            if s.is_empty() {
                                format!("{chunk_size} B")
                            } else {
                                format!("\"{s}\" ({chunk_size} B)")
                            }
                        })
                        .unwrap_or_else(|| format!("{chunk_size} B"))
                } else {
                    format!("{chunk_size} B")
                };
                nodes.push(StructureNode::leaf(
                    ids,
                    name,
                    summary,
                    cursor,
                    avail_total,
                    ColorTag::Metadata,
                    depth,
                ));
            }
        }

        let Some(next) = payload_off.checked_add(padded_size) else {
            break;
        };
        if next <= cursor {
            break;
        }
        cursor = next;
    }

    nodes
}

pub(crate) fn expand_fmt(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    offset: u64,
    size: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let end = offset.saturating_add(size).min(source.len());
    let Some(payload) = offset.checked_add(8) else {
        return Vec::new();
    };
    let mut children = Vec::new();

    if payload.checked_add(2).is_some_and(|e| e <= end)
        && let Some(tag) = read_u16_le(source, payload)
    {
        children.push(StructureNode::leaf(
            ids,
            "Audio Format",
            format!("{} (0x{tag:04X})", wav_format_name(tag)),
            payload,
            2,
            ColorTag::Header,
            depth,
        ));
    }
    if let Some(ch_off) = payload.checked_add(2)
        && ch_off.checked_add(2).is_some_and(|e| e <= end)
        && let Some(ch) = read_u16_le(source, ch_off)
    {
        children.push(StructureNode::leaf(
            ids,
            "Channels",
            format!("{ch}"),
            ch_off,
            2,
            ColorTag::Metadata,
            depth,
        ));
    }
    if let Some(rate_off) = payload.checked_add(4)
        && rate_off.checked_add(4).is_some_and(|e| e <= end)
        && let Some(rate) = read_u32_le(source, rate_off)
    {
        children.push(StructureNode::leaf(
            ids,
            "Sample Rate",
            format!("{rate} Hz"),
            rate_off,
            4,
            ColorTag::Metadata,
            depth,
        ));
    }
    if let Some(br_off) = payload.checked_add(8)
        && br_off.checked_add(4).is_some_and(|e| e <= end)
        && let Some(byte_rate) = read_u32_le(source, br_off)
    {
        children.push(StructureNode::leaf(
            ids,
            "Byte Rate",
            format!("{byte_rate} B/s"),
            br_off,
            4,
            ColorTag::Metadata,
            depth,
        ));
    }
    if let Some(align_off) = payload.checked_add(12)
        && align_off.checked_add(2).is_some_and(|e| e <= end)
        && let Some(align) = read_u16_le(source, align_off)
    {
        children.push(StructureNode::leaf(
            ids,
            "Block Align",
            format!("{align} B"),
            align_off,
            2,
            ColorTag::Metadata,
            depth,
        ));
    }
    if let Some(bps_off) = payload.checked_add(14)
        && bps_off.checked_add(2).is_some_and(|e| e <= end)
        && let Some(bps) = read_u16_le(source, bps_off)
    {
        children.push(StructureNode::leaf(
            ids,
            "Bits Per Sample",
            format!("{bps} bits"),
            bps_off,
            2,
            ColorTag::Metadata,
            depth,
        ));
    }
    children
}

fn wav_format_name(tag: u16) -> &'static str {
    match tag {
        1 => "PCM",
        3 => "IEEE Float",
        6 => "A-Law",
        7 => "mu-Law",
        0xFFFE => "Extensible",
        _ => "Compressed",
    }
}
