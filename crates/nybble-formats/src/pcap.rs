use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{read_bytes, read_u16, read_u32};

pub(crate) fn parse_pcap_top(source: &dyn ByteSource, ids: &mut IdGen) -> Vec<StructureNode> {
    let mut nodes = Vec::new();
    let len = source.len();
    if len < 24 {
        return nodes;
    }
    let Some(magic) = read_bytes::<4>(source, 0) else {
        return nodes;
    };
    let (is_le, is_ns) = match magic {
        [0xD4, 0xC3, 0xB2, 0xA1] => (true, false),
        [0xA1, 0xB2, 0xC3, 0xD4] => (false, false),
        [0x4D, 0x3C, 0xB2, 0xA1] => (true, true),
        [0xA1, 0xB2, 0x3C, 0x4D] => (false, true),
        _ => return nodes,
    };

    let maj = read_u16(source, 4, is_le).unwrap_or(0);
    let min = read_u16(source, 6, is_le).unwrap_or(0);
    let snaplen = read_u32(source, 16, is_le).unwrap_or(0);
    let linktype = read_u32(source, 20, is_le).unwrap_or(0);
    let endian_label = if is_le { "LE" } else { "BE" };
    let prec_label = if is_ns { "ns" } else { "us" };

    nodes.push(StructureNode::lazy(
        ids,
        "PCAP Global Header",
        format!(
            "v{maj}.{min}, {endian_label}, {prec_label}, snap={snaplen}, {}",
            link_type_name(linktype)
        ),
        0,
        24,
        ColorTag::Header,
        0,
        ExpandToken::PcapHeader { is_le },
    ));

    if len > 24 {
        nodes.push(StructureNode::lazy(
            ids,
            "Packet Records",
            format!("{} B capture stream", len - 24),
            24,
            len - 24,
            ColorTag::Directory,
            0,
            ExpandToken::PcapPackets {
                start: 24,
                is_le,
                is_ns,
            },
        ));
    }

    nodes
}

pub(crate) fn expand_pcap_header(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    is_le: bool,
    depth: usize,
) -> Vec<StructureNode> {
    let mut children = Vec::new();
    let maj = read_u16(source, 4, is_le).unwrap_or(0);
    let min = read_u16(source, 6, is_le).unwrap_or(0);
    let snaplen = read_u32(source, 16, is_le).unwrap_or(0);
    let linktype = read_u32(source, 20, is_le).unwrap_or(0);

    children.push(StructureNode::leaf(
        ids,
        "Magic",
        if is_le { "Little-Endian" } else { "Big-Endian" },
        0,
        4,
        ColorTag::Signature,
        depth,
    ));
    children.push(StructureNode::leaf(
        ids,
        "Version",
        format!("{maj}.{min}"),
        4,
        4,
        ColorTag::Header,
        depth,
    ));
    children.push(StructureNode::leaf(
        ids,
        "Snaplen",
        format!("{snaplen} B"),
        16,
        4,
        ColorTag::Metadata,
        depth,
    ));
    children.push(StructureNode::leaf(
        ids,
        "Link Layer",
        format!("{linktype} ({})", link_type_name(linktype)),
        20,
        4,
        ColorTag::Table,
        depth,
    ));
    children
}

pub(crate) fn expand_pcap_packets(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    start: u64,
    is_le: bool,
    is_ns: bool,
    depth: usize,
) -> Vec<StructureNode> {
    let mut children = Vec::new();
    let len = source.len();
    let mut off = start;
    let mut index = 0usize;
    let sub_unit = if is_ns { "ns" } else { "us" };

    while off + 16 <= len && index < limits.max_nodes_per_expand {
        let ts_sec = read_u32(source, off, is_le).unwrap_or(0);
        let ts_sub = read_u32(source, off + 4, is_le).unwrap_or(0);
        let incl_len = read_u32(source, off + 8, is_le).unwrap_or(0) as u64;
        let orig_len = read_u32(source, off + 12, is_le).unwrap_or(0) as u64;

        let payload_start = off + 16;
        let avail = len.saturating_sub(payload_start);
        let actual_payload = incl_len.min(avail);
        let truncated = incl_len > avail;
        let total = 16u64.saturating_add(actual_payload);
        let trunc_note = if truncated { " (truncated)" } else { "" };

        let sub_fmt = if is_ns {
            format!("{ts_sub:09}")
        } else {
            format!("{ts_sub:06}")
        };
        children.push(StructureNode::lazy(
            ids,
            format!("Packet #{index}"),
            format!("t={ts_sec}.{sub_fmt}{sub_unit}, cap={incl_len}/{orig_len} B{trunc_note}"),
            off,
            total,
            ColorTag::Payload,
            depth,
            ExpandToken::PcapPacket {
                offset: off,
                incl_len: actual_payload,
                orig_len,
                is_le,
            },
        ));

        off = payload_start.saturating_add(actual_payload);
        index += 1;
        if truncated {
            break;
        }
    }

    if off < len && index >= limits.max_nodes_per_expand {
        children.push(StructureNode::leaf(
            ids,
            "Remaining Capture Bytes",
            format!(
                "{} B (capped at {} packets)",
                len - off,
                limits.max_nodes_per_expand
            ),
            off,
            len - off,
            ColorTag::Footer,
            depth,
        ));
    }

    children
}

pub(crate) fn expand_pcap_packet(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    offset: u64,
    incl_len: u64,
    orig_len: u64,
    is_le: bool,
    depth: usize,
) -> Vec<StructureNode> {
    let mut children = Vec::new();
    let ts_sec = read_u32(source, offset, is_le).unwrap_or(0);
    let ts_sub = read_u32(source, offset + 4, is_le).unwrap_or(0);
    children.push(StructureNode::leaf(
        ids,
        "Packet Header",
        format!("ts={ts_sec}.{ts_sub}, captured={incl_len} B, orig={orig_len} B"),
        offset,
        16,
        ColorTag::Header,
        depth,
    ));
    if incl_len > 0 {
        children.push(StructureNode::leaf(
            ids,
            "Packet Payload",
            format!("{incl_len} B"),
            offset + 16,
            incl_len,
            ColorTag::Payload,
            depth,
        ));
    }
    children
}

pub(crate) fn parse_pcapng_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let mut nodes = Vec::new();
    let len = source.len();
    let mut off = 0u64;
    let mut current_is_le = true;
    let mut count = 0usize;

    while off + 12 <= len && count < limits.max_nodes_per_expand {
        // Peek byte-order magic if this block is a Section Header Block (0x0A0D0D0A).
        if read_bytes::<4>(source, off) == Some([0x0A, 0x0D, 0x0D, 0x0A])
            && let Some(bom) = read_bytes::<4>(source, off + 8)
        {
            if bom == [0x4D, 0x3C, 0x2B, 0x1A] {
                current_is_le = true;
            } else if bom == [0x1A, 0x2B, 0x3C, 0x4D] {
                current_is_le = false;
            }
        }

        let block_type = read_u32(source, off, current_is_le).unwrap_or(0);
        let raw_len = read_u32(source, off + 4, current_is_le).unwrap_or(0) as u64;
        if raw_len < 12 || !raw_len.is_multiple_of(4) {
            nodes.push(StructureNode::leaf(
                ids,
                format!("Invalid Block (0x{block_type:08X})"),
                format!("Invalid PCAPNG block length {raw_len}"),
                off,
                len - off,
                ColorTag::Footer,
                0,
            ));
            break;
        }

        let avail = len - off;
        let actual_len = raw_len.min(avail);
        let truncated = raw_len > avail;
        let (title, color) = pcapng_block_meta(block_type);
        let trunc_note = if truncated { " (truncated)" } else { "" };

        nodes.push(StructureNode::lazy(
            ids,
            title,
            format!("type=0x{block_type:08X}, {raw_len} B{trunc_note}"),
            off,
            actual_len,
            color,
            0,
            ExpandToken::PcapNgBlock {
                offset: off,
                block_type,
                total_len: actual_len,
                is_le: current_is_le,
            },
        ));

        off = off.saturating_add(actual_len);
        count += 1;
        if truncated {
            break;
        }
    }

    nodes
}

pub(crate) fn expand_pcapng_block(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    offset: u64,
    block_type: u32,
    total_len: u64,
    is_le: bool,
    depth: usize,
) -> Vec<StructureNode> {
    let mut children = Vec::new();
    if total_len < 8 {
        return children;
    }

    children.push(StructureNode::leaf(
        ids,
        "Block Type & Length",
        format!(
            "0x{block_type:08X}, {total_len} B ({})",
            if is_le { "LE" } else { "BE" }
        ),
        offset,
        8,
        ColorTag::Header,
        depth,
    ));

    let body_start = offset + 8;
    let body_end = offset.saturating_add(total_len.saturating_sub(4));

    if block_type == 0x0A0D_0D0A && body_end >= offset + 24 {
        let maj = read_u16(source, offset + 12, is_le).unwrap_or(0);
        let min = read_u16(source, offset + 14, is_le).unwrap_or(0);
        children.push(StructureNode::leaf(
            ids,
            "Section Header Fields",
            format!("v{maj}.{min}"),
            body_start,
            body_end - body_start,
            ColorTag::Metadata,
            depth,
        ));
    } else if block_type == 0x0000_0001 && body_end >= offset + 16 {
        let linktype = read_u16(source, offset + 8, is_le).unwrap_or(0);
        let snaplen = read_u32(source, offset + 12, is_le).unwrap_or(0);
        children.push(StructureNode::leaf(
            ids,
            "Interface Description",
            format!(
                "link={} ({}), snap={snaplen}",
                linktype,
                link_type_name(linktype as u32)
            ),
            body_start,
            body_end - body_start,
            ColorTag::Table,
            depth,
        ));
    } else if block_type == 0x0000_0006 && body_end >= offset + 28 {
        let iface_id = read_u32(source, offset + 8, is_le).unwrap_or(0);
        let cap_len = read_u32(source, offset + 20, is_le).unwrap_or(0);
        let orig_len = read_u32(source, offset + 24, is_le).unwrap_or(0);
        children.push(StructureNode::leaf(
            ids,
            "EPB Metadata",
            format!("iface={iface_id}, cap={cap_len}/{orig_len} B"),
            offset + 8,
            20,
            ColorTag::Metadata,
            depth,
        ));
        let pkt_start = offset + 28;
        let pkt_len = (cap_len as u64).min(body_end.saturating_sub(pkt_start));
        if pkt_len > 0 {
            children.push(StructureNode::leaf(
                ids,
                "Packet Data",
                format!("{pkt_len} B"),
                pkt_start,
                pkt_len,
                ColorTag::Payload,
                depth,
            ));
        }
    } else if body_end > body_start {
        children.push(StructureNode::leaf(
            ids,
            "Block Body",
            format!("{} B", body_end - body_start),
            body_start,
            body_end - body_start,
            ColorTag::Payload,
            depth,
        ));
    }

    if total_len >= 12 && read_u32(source, offset + total_len - 4, is_le) == Some(total_len as u32)
    {
        children.push(StructureNode::leaf(
            ids,
            "Trailing Block Length",
            format!("{total_len} B"),
            offset + total_len - 4,
            4,
            ColorTag::Footer,
            depth,
        ));
    }

    children
}

fn pcapng_block_meta(block_type: u32) -> (&'static str, ColorTag) {
    match block_type {
        0x0A0D_0D0A => ("Section Header (SHB)", ColorTag::Signature),
        0x0000_0001 => ("Interface Description (IDB)", ColorTag::Header),
        0x0000_0003 => ("Simple Packet (SPB)", ColorTag::Payload),
        0x0000_0004 => ("Name Resolution (NRB)", ColorTag::Table),
        0x0000_0005 => ("Interface Statistics (ISB)", ColorTag::Metadata),
        0x0000_0006 => ("Enhanced Packet (EPB)", ColorTag::Payload),
        0x0000_0BAD | 0x4000_0BAD => ("Custom Block", ColorTag::Metadata),
        _ => ("PCAPNG Block", ColorTag::Directory),
    }
}

fn link_type_name(code: u32) -> &'static str {
    match code {
        0 => "NULL/Loopback",
        1 => "Ethernet",
        101 => "Raw IP",
        105 => "IEEE 802.11",
        113 => "Linux SLL",
        228 => "IPv4",
        229 => "IPv6",
        _ => "Other",
    }
}
