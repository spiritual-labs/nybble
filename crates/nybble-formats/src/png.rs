use std::sync::atomic::AtomicBool;

use nybble_core::{ByteSource, CrcParams};

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{format_ascii_fixed, read_bytes, read_u32_be};

const PNG_MAGIC: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let file_len = source.len();
    if file_len < 8 || read_bytes::<8>(source, 0) != Some(PNG_MAGIC) {
        return Vec::new();
    }

    let mut nodes = vec![StructureNode::leaf(
        ids,
        "PNG Signature",
        "89 50 4E 47 0D 0A 1A 0A",
        0,
        8,
        ColorTag::Signature,
        0,
    )];

    let mut offset = 8u64;
    let mut chunks = 0usize;
    while offset < file_len && chunks < limits.max_nodes_per_expand {
        let Some(header) = read_bytes::<8>(source, offset) else {
            break;
        };
        let payload_len = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        let chunk_type = [header[4], header[5], header[6], header[7]];
        let type_str = format_ascii_fixed(&chunk_type);

        let Some(total_len) = 12u64.checked_add(payload_len as u64) else {
            break;
        };
        let avail_len = total_len.min(file_len - offset);
        let color = match &chunk_type {
            b"IHDR" => ColorTag::Header,
            b"IDAT" => ColorTag::Payload,
            b"IEND" => ColorTag::Footer,
            _ => ColorTag::Metadata,
        };

        let mut summary = format!("{payload_len} B");
        if &chunk_type == b"IHDR"
            && payload_len >= 13
            && avail_len >= 21
            && let (Some(w), Some(h)) = (
                read_u32_be(source, offset + 8),
                read_u32_be(source, offset + 12),
            )
        {
            summary = format!("{w}x{h}, {payload_len} B");
        }

        nodes.push(StructureNode::lazy(
            ids,
            type_str,
            summary,
            offset,
            avail_len,
            color,
            0,
            ExpandToken::PngChunk {
                offset,
                payload_len,
                chunk_type,
            },
        ));

        chunks += 1;
        if &chunk_type == b"IEND" {
            break;
        }
        let Some(next) = offset.checked_add(total_len) else {
            break;
        };
        if next <= offset {
            break;
        }
        offset = next;
    }

    nodes
}

pub(crate) fn expand_chunk(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    offset: u64,
    payload_len: u32,
    chunk_type: [u8; 4],
    depth: usize,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let mut children = Vec::new();

    if offset + 4 <= file_len {
        children.push(StructureNode::leaf(
            ids,
            "Length",
            format!("{payload_len} bytes"),
            offset,
            4,
            ColorTag::Header,
            depth,
        ));
    }
    if offset + 8 <= file_len {
        children.push(StructureNode::leaf(
            ids,
            "Chunk Type",
            format_ascii_fixed(&chunk_type),
            offset + 4,
            4,
            ColorTag::Header,
            depth,
        ));
    }

    let data_offset = offset.saturating_add(8);
    if payload_len > 0 && data_offset < file_len {
        let data_len = (payload_len as u64).min(file_len - data_offset);
        let mut data_node = StructureNode::leaf(
            ids,
            "Chunk Data",
            format!("{data_len} bytes"),
            data_offset,
            data_len,
            ColorTag::Payload,
            depth,
        );
        if &chunk_type == b"IHDR"
            && data_len >= 13
            && let Some(ihdr) = read_bytes::<13>(source, data_offset)
        {
            let w = u32::from_be_bytes([ihdr[0], ihdr[1], ihdr[2], ihdr[3]]);
            let h = u32::from_be_bytes([ihdr[4], ihdr[5], ihdr[6], ihdr[7]]);
            let bit_depth = ihdr[8];
            let color_type = ihdr[9];
            let compression = ihdr[10];
            let filter = ihdr[11];
            let interlace = ihdr[12];
            let sub_depth = depth + 1;
            data_node.children = vec![
                StructureNode::leaf(
                    ids,
                    "Width",
                    format!("{w} px"),
                    data_offset,
                    4,
                    ColorTag::Header,
                    sub_depth,
                ),
                StructureNode::leaf(
                    ids,
                    "Height",
                    format!("{h} px"),
                    data_offset + 4,
                    4,
                    ColorTag::Header,
                    sub_depth,
                ),
                StructureNode::leaf(
                    ids,
                    "Bit Depth",
                    format!("{bit_depth}"),
                    data_offset + 8,
                    1,
                    ColorTag::Metadata,
                    sub_depth,
                ),
                StructureNode::leaf(
                    ids,
                    "Color Type",
                    format!("{color_type}"),
                    data_offset + 9,
                    1,
                    ColorTag::Metadata,
                    sub_depth,
                ),
                StructureNode::leaf(
                    ids,
                    "Compression",
                    format!("{compression}"),
                    data_offset + 10,
                    1,
                    ColorTag::Metadata,
                    sub_depth,
                ),
                StructureNode::leaf(
                    ids,
                    "Filter",
                    format!("{filter}"),
                    data_offset + 11,
                    1,
                    ColorTag::Metadata,
                    sub_depth,
                ),
                StructureNode::leaf(
                    ids,
                    "Interlace",
                    format!("{interlace}"),
                    data_offset + 12,
                    1,
                    ColorTag::Metadata,
                    sub_depth,
                ),
            ];
            data_node.has_children = true;
            data_node.children_loaded = true;
        }
        children.push(data_node);
    }

    if let Some(crc_offset) = data_offset.checked_add(payload_len as u64)
        && crc_offset + 4 <= file_len
        && let Some(crc) = read_u32_be(source, crc_offset)
    {
        let crc_span_len = 4u64.saturating_add(payload_len as u64);
        let expected = if crc_span_len <= 32 * 1024 * 1024 {
            nybble_core::compute_custom_crc(
                source,
                offset + 4,
                crc_span_len,
                CrcParams::CRC32_IEEE,
                &AtomicBool::new(false),
            )
            .ok()
            .map(|v| v as u32)
        } else {
            None
        };
        let (summary, repair_bytes) = match expected {
            Some(exp) if exp == crc => (format!("0x{crc:08X} [OK]"), None),
            Some(exp) => (
                format!("0x{crc:08X} [MISMATCH expected 0x{exp:08X}]"),
                Some(exp.to_be_bytes().to_vec()),
            ),
            None => (format!("0x{crc:08X}"), None),
        };
        let mut node = StructureNode::leaf(
            ids,
            "CRC32",
            summary,
            crc_offset,
            4,
            ColorTag::Footer,
            depth,
        );
        node.repair_bytes = repair_bytes;
        children.push(node);
    }

    children
}
