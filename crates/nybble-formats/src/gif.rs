use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{read_bytes, read_u16_le};

const MAX_GIF_SUBBLOCKS: usize = 65_536;

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let mut nodes = Vec::new();
    let len = source.len();
    if len < 13 {
        return nodes;
    }

    let sig = read_bytes::<6>(source, 0).unwrap_or(*b"GIF89a");
    let sig_str = String::from_utf8_lossy(&sig).into_owned();
    nodes.push(StructureNode::leaf(
        ids,
        "GIF Signature",
        sig_str,
        0,
        6,
        ColorTag::Signature,
        0,
    ));

    let width = read_u16_le(source, 6).unwrap_or(0);
    let height = read_u16_le(source, 8).unwrap_or(0);
    let packed = read_bytes::<1>(source, 10).map(|b| b[0]).unwrap_or(0);
    let has_gct = (packed & 0x80) != 0;
    let gct_entries = 1usize << ((packed & 0x07) + 1);
    let gct_len = if has_gct {
        (gct_entries as u64).saturating_mul(3)
    } else {
        0
    };

    nodes.push(StructureNode::lazy(
        ids,
        "Logical Screen Descriptor",
        format!(
            "{width}x{height} px, gct={}",
            if has_gct {
                format!("{gct_entries} colors")
            } else {
                "none".to_owned()
            }
        ),
        6,
        7,
        ColorTag::Header,
        0,
        ExpandToken::GifLsd,
    ));

    let mut off = 13u64;
    if has_gct && off < len {
        let actual_gct = gct_len.min(len - off);
        nodes.push(StructureNode::leaf(
            ids,
            "Global Color Table",
            format!("{gct_entries} entries ({actual_gct} B)"),
            off,
            actual_gct,
            ColorTag::Table,
            0,
        ));
        off += actual_gct;
    }

    let mut count = 0usize;
    while off < len && count < limits.max_nodes_per_expand {
        let Some([intro]) = read_bytes::<1>(source, off) else {
            break;
        };
        match intro {
            0x3B => {
                nodes.push(StructureNode::leaf(
                    ids,
                    "GIF Trailer",
                    "3B",
                    off,
                    1,
                    ColorTag::Footer,
                    0,
                ));
                break;
            }
            0x21 => {
                let label = read_bytes::<1>(source, off + 1).map(|b| b[0]).unwrap_or(0);
                let sub_start = off + 2;
                let end = skip_subblocks(source, sub_start, len);
                nodes.push(StructureNode::leaf(
                    ids,
                    format!("Extension (0x{label:02X}: {})", ext_label_name(label)),
                    format!("{} B", end - off),
                    off,
                    end - off,
                    ColorTag::Metadata,
                    0,
                ));
                off = end;
                count += 1;
            }
            0x2C => {
                if off + 10 > len {
                    nodes.push(StructureNode::leaf(
                        ids,
                        "Truncated Image Descriptor",
                        format!("{} B", len - off),
                        off,
                        len - off,
                        ColorTag::Footer,
                        0,
                    ));
                    break;
                }
                let img_w = read_u16_le(source, off + 5).unwrap_or(0);
                let img_h = read_u16_le(source, off + 7).unwrap_or(0);
                let ipacked = read_bytes::<1>(source, off + 9).map(|b| b[0]).unwrap_or(0);
                let has_lct = (ipacked & 0x80) != 0;
                let lct_entries = 1u64 << ((ipacked & 0x07) + 1);
                let lct_len = if has_lct {
                    lct_entries.saturating_mul(3)
                } else {
                    0
                };
                let after_desc = off + 10;
                let actual_lct = lct_len.min(len.saturating_sub(after_desc));
                let lzw_start = after_desc + actual_lct;
                let data_end = if lzw_start < len {
                    skip_subblocks(source, lzw_start + 1, len)
                } else {
                    len
                };
                let data_len = data_end.saturating_sub(lzw_start);

                nodes.push(StructureNode::lazy(
                    ids,
                    "Image Frame",
                    format!("{img_w}x{img_h} px, {data_len} B compressed"),
                    off,
                    data_end - off,
                    ColorTag::Payload,
                    0,
                    ExpandToken::GifImage {
                        offset: off,
                        lct_len: actual_lct,
                        data_offset: lzw_start,
                        data_len,
                    },
                ));
                off = data_end;
                count += 1;
            }
            _ => {
                nodes.push(StructureNode::leaf(
                    ids,
                    "Trailing / Unknown Bytes",
                    format!("intro=0x{intro:02X}, {} B", len - off),
                    off,
                    len - off,
                    ColorTag::Footer,
                    0,
                ));
                break;
            }
        }
    }

    nodes
}

pub(crate) fn expand_lsd(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    depth: usize,
) -> Vec<StructureNode> {
    let w = read_u16_le(source, 6).unwrap_or(0);
    let h = read_u16_le(source, 8).unwrap_or(0);
    let packed = read_bytes::<1>(source, 10).map(|b| b[0]).unwrap_or(0);
    let bg = read_bytes::<1>(source, 11).map(|b| b[0]).unwrap_or(0);
    let aspect = read_bytes::<1>(source, 12).map(|b| b[0]).unwrap_or(0);

    vec![
        StructureNode::leaf(
            ids,
            "Canvas Dimensions",
            format!("{w}x{h} px"),
            6,
            4,
            ColorTag::Header,
            depth,
        ),
        StructureNode::leaf(
            ids,
            "Packed Flags",
            format!("0x{packed:02X} (GCT={})", (packed & 0x80) != 0),
            10,
            1,
            ColorTag::Metadata,
            depth,
        ),
        StructureNode::leaf(
            ids,
            "Background Index & Aspect",
            format!("bg={bg}, aspect={aspect}"),
            11,
            2,
            ColorTag::Metadata,
            depth,
        ),
    ]
}

pub(crate) fn expand_image(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    offset: u64,
    lct_len: u64,
    data_offset: u64,
    data_len: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let mut children = Vec::new();
    let left = read_u16_le(source, offset + 1).unwrap_or(0);
    let top = read_u16_le(source, offset + 3).unwrap_or(0);
    let w = read_u16_le(source, offset + 5).unwrap_or(0);
    let h = read_u16_le(source, offset + 7).unwrap_or(0);

    children.push(StructureNode::leaf(
        ids,
        "Image Descriptor",
        format!("pos=({left},{top}), {w}x{h} px"),
        offset,
        10,
        ColorTag::Header,
        depth,
    ));

    if lct_len > 0 {
        children.push(StructureNode::leaf(
            ids,
            "Local Color Table",
            format!("{lct_len} B"),
            offset + 10,
            lct_len,
            ColorTag::Table,
            depth,
        ));
    }

    if data_len > 0 {
        children.push(StructureNode::leaf(
            ids,
            "LZW Image Data",
            format!("{data_len} B"),
            data_offset,
            data_len,
            ColorTag::Payload,
            depth,
        ));
    }

    children
}

fn skip_subblocks(source: &dyn ByteSource, start: u64, file_len: u64) -> u64 {
    let mut off = start.min(file_len);
    let mut steps = 0usize;
    while off < file_len && steps < MAX_GIF_SUBBLOCKS {
        let Some([sub_len]) = read_bytes::<1>(source, off) else {
            return file_len;
        };
        off += 1;
        if sub_len == 0 {
            return off;
        }
        off = off.saturating_add(sub_len as u64).min(file_len);
        steps += 1;
    }
    off
}

fn ext_label_name(label: u8) -> &'static str {
    match label {
        0x01 => "Plain Text",
        0xF9 => "Graphic Control",
        0xFE => "Comment",
        0xFF => "Application",
        _ => "Other",
    }
}
