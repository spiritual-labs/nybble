use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{read_bytes, read_u16_le, read_u32_le, read_u64_le};

const MAX_ZSTD_BLOCKS_PER_FRAME: usize = 4096;

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let mut nodes = Vec::new();
    let len = source.len();
    let mut off = 0u64;
    let mut frame_idx = 0usize;

    while off + 4 <= len && frame_idx < limits.max_nodes_per_expand {
        let Some(magic) = read_u32_le(source, off) else {
            break;
        };

        if (magic & 0xFFFF_FFF0) == 0x184D_2A50 {
            let Some(frame_size) = read_u32_le(source, off + 4) else {
                break;
            };
            let total = 8u64.saturating_add(frame_size as u64).min(len - off);
            nodes.push(StructureNode::leaf(
                ids,
                format!("Skippable Frame (0x{:02X})", magic & 0xF),
                format!("payload={frame_size} B"),
                off,
                total,
                ColorTag::Metadata,
                0,
            ));
            off = off.saturating_add(total);
            frame_idx += 1;
            continue;
        }

        if magic != 0xFD2F_B528 {
            break;
        }

        let Some(meta) = inspect_frame(source, off, len) else {
            break;
        };
        let frame_len = meta.frame_end.saturating_sub(off);
        let trunc_note = if meta.truncated { " (truncated)" } else { "" };
        let csum_note = if meta.checksum_flag { ", +CRC" } else { "" };
        let fcs_note = meta
            .content_size
            .map(|s| format!(", orig={s} B"))
            .unwrap_or_default();

        nodes.push(StructureNode::lazy(
            ids,
            format!("Zstd Frame #{frame_idx}"),
            format!(
                "{} block(s){fcs_note}{csum_note}, {frame_len} B{trunc_note}",
                meta.blocks.len()
            ),
            off,
            frame_len,
            ColorTag::Header,
            0,
            ExpandToken::ZstdFrame {
                offset: off,
                frame_end: meta.frame_end,
            },
        ));

        if meta.frame_end <= off {
            break;
        }
        off = meta.frame_end;
        frame_idx += 1;
        if meta.truncated {
            break;
        }
    }

    nodes
}

pub(crate) fn expand_frame(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    offset: u64,
    frame_end: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let mut children = Vec::new();
    let Some(meta) = inspect_frame(source, offset, frame_end.min(source.len())) else {
        return children;
    };

    children.push(StructureNode::leaf(
        ids,
        "Frame Magic",
        "28 B5 2F FD",
        offset,
        4,
        ColorTag::Signature,
        depth,
    ));
    children.push(StructureNode::leaf(
        ids,
        "Frame Header Descriptor",
        format!(
            "0x{:02X} (single_seg={}, checksum={}, did_len={})",
            meta.fhd, meta.single_segment, meta.checksum_flag, meta.did_len
        ),
        offset + 4,
        1,
        ColorTag::Header,
        depth,
    ));

    let mut hdr_pos = offset + 5;
    if !meta.single_segment && hdr_pos < meta.blocks_start {
        let win = read_bytes::<1>(source, hdr_pos).map(|b| b[0]).unwrap_or(0);
        children.push(StructureNode::leaf(
            ids,
            "Window Descriptor",
            format!("0x{win:02X}"),
            hdr_pos,
            1,
            ColorTag::Metadata,
            depth,
        ));
        hdr_pos += 1;
    }
    if meta.did_len > 0 && hdr_pos + meta.did_len <= meta.blocks_start {
        children.push(StructureNode::leaf(
            ids,
            "Dictionary ID",
            format!("{} B", meta.did_len),
            hdr_pos,
            meta.did_len,
            ColorTag::Table,
            depth,
        ));
        hdr_pos += meta.did_len;
    }
    if meta.fcs_len > 0 && hdr_pos + meta.fcs_len <= meta.blocks_start {
        let val_str = meta
            .content_size
            .map(|v| format!("{v} B"))
            .unwrap_or_else(|| format!("{} B", meta.fcs_len));
        children.push(StructureNode::leaf(
            ids,
            "Frame Content Size",
            val_str,
            hdr_pos,
            meta.fcs_len,
            ColorTag::Metadata,
            depth,
        ));
    }

    for (idx, blk) in meta
        .blocks
        .iter()
        .take(limits.max_nodes_per_expand)
        .enumerate()
    {
        let last_note = if blk.last { " [Last]" } else { "" };
        children.push(StructureNode::leaf(
            ids,
            format!("Block #{idx} ({})", block_type_name(blk.btype)),
            format!("size={} B{last_note}", blk.bsize),
            blk.offset,
            blk.total_len,
            ColorTag::Payload,
            depth,
        ));
    }

    if let Some(csum_off) = meta.checksum_offset
        && csum_off + 4 <= frame_end
    {
        let csum = read_u32_le(source, csum_off).unwrap_or(0);
        children.push(StructureNode::leaf(
            ids,
            "Content Checksum",
            format!("0x{csum:08X}"),
            csum_off,
            4,
            ColorTag::Footer,
            depth,
        ));
    }

    children
}

struct ZstdBlockInfo {
    offset: u64,
    total_len: u64,
    btype: u8,
    bsize: u64,
    last: bool,
}

struct ZstdFrameInfo {
    fhd: u8,
    single_segment: bool,
    checksum_flag: bool,
    did_len: u64,
    fcs_len: u64,
    content_size: Option<u64>,
    blocks_start: u64,
    blocks: Vec<ZstdBlockInfo>,
    checksum_offset: Option<u64>,
    frame_end: u64,
    truncated: bool,
}

fn inspect_frame(source: &dyn ByteSource, off: u64, max_end: u64) -> Option<ZstdFrameInfo> {
    if off + 5 > max_end {
        return None;
    }
    let fhd = read_bytes::<1>(source, off + 4)?[0];
    let fcs_flag = fhd >> 6;
    let single_segment = (fhd & 0x20) != 0;
    let checksum_flag = (fhd & 0x04) != 0;
    let did_flag = fhd & 0x03;

    let did_len: u64 = match did_flag {
        0 => 0,
        1 => 1,
        2 => 2,
        _ => 4,
    };
    let fcs_len: u64 = match fcs_flag {
        0 => u64::from(single_segment),
        1 => 2,
        2 => 4,
        _ => 8,
    };

    let mut pos = off + 5;
    if !single_segment {
        pos = pos.saturating_add(1);
    }
    pos = pos.saturating_add(did_len);
    if pos + fcs_len > max_end {
        return Some(ZstdFrameInfo {
            fhd,
            single_segment,
            checksum_flag,
            did_len,
            fcs_len,
            content_size: None,
            blocks_start: max_end,
            blocks: Vec::new(),
            checksum_offset: None,
            frame_end: max_end,
            truncated: true,
        });
    }

    let content_size = match fcs_len {
        0 => None,
        1 => read_bytes::<1>(source, pos).map(|b| b[0] as u64),
        2 => read_u16_le(source, pos).map(|v| (v as u64) + 256),
        4 => read_u32_le(source, pos).map(|v| v as u64),
        8 => read_u64_le(source, pos),
        _ => None,
    };
    pos = pos.saturating_add(fcs_len);
    let blocks_start = pos;

    let mut blocks = Vec::new();
    let mut truncated = false;
    let mut reached_last = false;
    while pos + 3 <= max_end && blocks.len() < MAX_ZSTD_BLOCKS_PER_FRAME {
        let Some(bh) = read_bytes::<3>(source, pos) else {
            truncated = true;
            break;
        };
        let hdr_val = (bh[0] as u32) | ((bh[1] as u32) << 8) | ((bh[2] as u32) << 16);
        let last = (hdr_val & 1) != 0;
        let btype = ((hdr_val >> 1) & 3) as u8;
        let bsize = (hdr_val >> 3) as u64;
        if btype == 3 {
            truncated = true;
            break;
        }
        let payload_bytes = if btype == 1 { 1 } else { bsize };
        let wanted = 3u64.saturating_add(payload_bytes);
        let avail = max_end - pos;
        let actual = wanted.min(avail);
        if wanted > avail {
            truncated = true;
        }
        blocks.push(ZstdBlockInfo {
            offset: pos,
            total_len: actual,
            btype,
            bsize,
            last,
        });
        pos = pos.saturating_add(actual);
        if last {
            reached_last = !truncated;
            break;
        }
        if truncated {
            break;
        }
    }

    if !reached_last && !truncated && pos >= max_end {
        truncated = true;
    }

    let mut checksum_offset = None;
    if reached_last && checksum_flag {
        if pos + 4 <= max_end {
            checksum_offset = Some(pos);
            pos += 4;
        } else {
            truncated = true;
            pos = max_end;
        }
    }

    Some(ZstdFrameInfo {
        fhd,
        single_segment,
        checksum_flag,
        did_len,
        fcs_len,
        content_size,
        blocks_start,
        blocks,
        checksum_offset,
        frame_end: pos,
        truncated,
    })
}

fn block_type_name(btype: u8) -> &'static str {
    match btype {
        0 => "Raw",
        1 => "RLE",
        2 => "Compressed",
        _ => "Reserved",
    }
}
