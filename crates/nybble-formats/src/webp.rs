use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{read_bytes, read_u16_le, read_u32_le};

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let mut nodes = Vec::new();
    let len = source.len();
    if len < 12 {
        return nodes;
    }

    let riff_size = read_u32_le(source, 4).unwrap_or(0);
    nodes.push(StructureNode::leaf(
        ids,
        "RIFF/WEBP Header",
        format!("size={riff_size} B"),
        0,
        12,
        ColorTag::Signature,
        0,
    ));

    let riff_end = if riff_size == 0 {
        len
    } else {
        8u64.saturating_add(riff_size as u64).min(len)
    };
    let mut off = 12u64;
    let mut count = 0usize;
    while off + 8 <= riff_end && count < limits.max_nodes_per_expand {
        let Some(fourcc) = read_bytes::<4>(source, off) else {
            break;
        };
        let chunk_size = read_u32_le(source, off + 4).unwrap_or(0) as u64;
        let payload_start = off + 8;
        let padded_size = chunk_size.saturating_add(chunk_size & 1);
        let avail = riff_end.saturating_sub(payload_start);
        let actual_padded = padded_size.min(avail);
        let actual_payload = chunk_size.min(avail);
        let truncated = chunk_size > avail;
        let total = 8u64.saturating_add(actual_padded);
        let tag = fourcc_display(&fourcc);
        let (title, color) = webp_chunk_meta(&fourcc);
        let preview = chunk_preview(source, &fourcc, payload_start, actual_payload, truncated);

        nodes.push(StructureNode::lazy(
            ids,
            format!("{tag} ({title})"),
            preview,
            off,
            total,
            color,
            0,
            ExpandToken::WebpChunk {
                offset: off,
                fourcc,
                payload_len: actual_payload,
            },
        ));

        off = payload_start.saturating_add(actual_padded);
        count += 1;
        if truncated {
            break;
        }
    }

    nodes
}

pub(crate) fn expand_chunk(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    offset: u64,
    fourcc: [u8; 4],
    payload_len: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let mut children = Vec::new();
    children.push(StructureNode::leaf(
        ids,
        "FourCC",
        fourcc_display(&fourcc),
        offset,
        4,
        ColorTag::Signature,
        depth,
    ));
    children.push(StructureNode::leaf(
        ids,
        "Chunk Size",
        format!("{payload_len} B"),
        offset + 4,
        4,
        ColorTag::Header,
        depth,
    ));

    let payload_start = offset + 8;
    if payload_len == 0 {
        return children;
    }

    match &fourcc {
        b"VP8X" if payload_len >= 10 => {
            let flags = read_u32_le(source, payload_start).unwrap_or(0);
            let w_m1 = read_u24_le(source, payload_start + 4).unwrap_or(0);
            let h_m1 = read_u24_le(source, payload_start + 7).unwrap_or(0);
            children.push(StructureNode::leaf(
                ids,
                "Feature Flags",
                format!("0x{flags:08X}"),
                payload_start,
                4,
                ColorTag::Metadata,
                depth,
            ));
            children.push(StructureNode::leaf(
                ids,
                "Canvas Size",
                format!("{}x{} px", w_m1 + 1, h_m1 + 1),
                payload_start + 4,
                6,
                ColorTag::Header,
                depth,
            ));
        }
        b"VP8L" if payload_len >= 5 => {
            let sig = read_bytes::<1>(source, payload_start)
                .map(|b| b[0])
                .unwrap_or(0);
            let packed = read_u32_le(source, payload_start + 1).unwrap_or(0);
            let width = (packed & 0x3FFF) + 1;
            let height = ((packed >> 14) & 0x3FFF) + 1;
            let has_alpha = (packed & (1 << 28)) != 0;
            children.push(StructureNode::leaf(
                ids,
                "VP8L Header",
                format!("sig=0x{sig:02X}, {width}x{height}, alpha={has_alpha}"),
                payload_start,
                5,
                ColorTag::Header,
                depth,
            ));
            if payload_len > 5 {
                children.push(StructureNode::leaf(
                    ids,
                    "Lossless Bitstream",
                    format!("{} B", payload_len - 5),
                    payload_start + 5,
                    payload_len - 5,
                    ColorTag::Payload,
                    depth,
                ));
            }
        }
        b"VP8 " if payload_len >= 10 => {
            let dims = parse_vp8_dimensions(source, payload_start, payload_len);
            let desc = match dims {
                Some((w, h)) => format!("{w}x{h} keyframe"),
                None => "Lossy bitstream".to_owned(),
            };
            children.push(StructureNode::leaf(
                ids,
                "VP8 Bitstream",
                format!("{desc}, {payload_len} B"),
                payload_start,
                payload_len,
                ColorTag::Payload,
                depth,
            ));
        }
        b"ANIM" if payload_len >= 6 => {
            let bg = read_u32_le(source, payload_start).unwrap_or(0);
            let loops = read_u16_le(source, payload_start + 4).unwrap_or(0);
            children.push(StructureNode::leaf(
                ids,
                "Animation Params",
                format!("bg=0x{bg:08X}, loops={loops}"),
                payload_start,
                6,
                ColorTag::Metadata,
                depth,
            ));
        }
        _ => {
            children.push(StructureNode::leaf(
                ids,
                "Chunk Payload",
                format!("{payload_len} B"),
                payload_start,
                payload_len,
                ColorTag::Payload,
                depth,
            ));
        }
    }

    children
}

fn chunk_preview(
    source: &dyn ByteSource,
    fourcc: &[u8; 4],
    payload_start: u64,
    payload_len: u64,
    truncated: bool,
) -> String {
    let trunc = if truncated { " (truncated)" } else { "" };
    match fourcc {
        b"VP8X" if payload_len >= 10 => {
            let w_m1 = read_u24_le(source, payload_start + 4).unwrap_or(0);
            let h_m1 = read_u24_le(source, payload_start + 7).unwrap_or(0);
            format!("{}x{}, {payload_len} B{trunc}", w_m1 + 1, h_m1 + 1)
        }
        b"VP8L" if payload_len >= 5 => {
            let packed = read_u32_le(source, payload_start + 1).unwrap_or(0);
            let w = (packed & 0x3FFF) + 1;
            let h = ((packed >> 14) & 0x3FFF) + 1;
            format!("{w}x{h}, {payload_len} B{trunc}")
        }
        b"VP8 " => {
            if let Some((w, h)) = parse_vp8_dimensions(source, payload_start, payload_len) {
                format!("{w}x{h}, {payload_len} B{trunc}")
            } else {
                format!("{payload_len} B{trunc}")
            }
        }
        _ => format!("{payload_len} B{trunc}"),
    }
}

fn parse_vp8_dimensions(source: &dyn ByteSource, start: u64, len: u64) -> Option<(u16, u16)> {
    if len < 10 {
        return None;
    }
    let sync = read_bytes::<3>(source, start + 3)?;
    if sync != [0x9D, 0x01, 0x2A] {
        return None;
    }
    let w = read_u16_le(source, start + 6)? & 0x3FFF;
    let h = read_u16_le(source, start + 8)? & 0x3FFF;
    Some((w, h))
}

fn read_u24_le(source: &dyn ByteSource, offset: u64) -> Option<u32> {
    let [b0, b1, b2] = read_bytes::<3>(source, offset)?;
    Some((b0 as u32) | ((b1 as u32) << 8) | ((b2 as u32) << 16))
}

fn webp_chunk_meta(fourcc: &[u8; 4]) -> (&'static str, ColorTag) {
    match fourcc {
        b"VP8X" => ("Extended Header", ColorTag::Header),
        b"VP8 " => ("Lossy Frame", ColorTag::Payload),
        b"VP8L" => ("Lossless Frame", ColorTag::Payload),
        b"ANIM" => ("Animation Header", ColorTag::Metadata),
        b"ANMF" => ("Animation Frame", ColorTag::Directory),
        b"ALPH" => ("Alpha Plane", ColorTag::Table),
        b"ICCP" | b"EXIF" | b"XMP " => ("Metadata", ColorTag::Metadata),
        _ => ("Chunk", ColorTag::Metadata),
    }
}

fn fourcc_display(fourcc: &[u8; 4]) -> String {
    fourcc
        .iter()
        .map(|&b| {
            if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}
