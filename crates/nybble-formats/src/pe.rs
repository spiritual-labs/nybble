use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{format_ascii_fixed, read_bytes, read_u16_le, read_u32_le, read_u64_le};

const DATA_DIR_NAMES: [&str; 16] = [
    "Export Table",
    "Import Table",
    "Resource Table",
    "Exception Table",
    "Certificate Table",
    "Base Relocation Table",
    "Debug",
    "Architecture",
    "Global Ptr",
    "TLS Table",
    "Load Config Table",
    "Bound Import",
    "IAT",
    "Delay Import Descriptor",
    "CLR Runtime Header",
    "Reserved",
];

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    _limits: &ParseLimits,
) -> Vec<StructureNode> {
    let file_len = source.len();
    if file_len < 64 {
        return Vec::new();
    }
    let Some(dos) = read_bytes::<64>(source, 0) else {
        return Vec::new();
    };
    if &dos[..2] != b"MZ" {
        return Vec::new();
    }

    let e_lfanew = u32::from_le_bytes([dos[60], dos[61], dos[62], dos[63]]) as u64;
    if read_bytes::<4>(source, e_lfanew) != Some(*b"PE\0\0") {
        return Vec::new();
    }

    let mut nodes = vec![StructureNode::leaf(
        ids,
        "DOS Header (MZ)",
        format!("e_lfanew = 0x{e_lfanew:X}"),
        0,
        64,
        ColorTag::Header,
        0,
    )];

    if e_lfanew > 64 {
        nodes.push(StructureNode::leaf(
            ids,
            "DOS Stub",
            format!("{} bytes", e_lfanew - 64),
            64,
            e_lfanew - 64,
            ColorTag::Metadata,
            0,
        ));
    }

    nodes.push(StructureNode::leaf(
        ids,
        "PE Signature",
        "PE\\0\\0",
        e_lfanew,
        4,
        ColorTag::Signature,
        0,
    ));

    let coff_off = e_lfanew.saturating_add(4);
    let Some(coff) = read_bytes::<20>(source, coff_off) else {
        return nodes;
    };
    let machine = u16::from_le_bytes([coff[0], coff[1]]);
    let num_sections = u16::from_le_bytes([coff[2], coff[3]]);
    let size_opt = u16::from_le_bytes([coff[16], coff[17]]) as u64;
    let characteristics = u16::from_le_bytes([coff[18], coff[19]]);

    nodes.push(StructureNode::leaf(
        ids,
        "COFF File Header",
        format!(
            "machine {}, {} sections, flags 0x{characteristics:04X}",
            machine_name(machine),
            num_sections
        ),
        coff_off,
        20,
        ColorTag::Header,
        0,
    ));

    let opt_off = coff_off.saturating_add(20);
    if size_opt >= 2 && opt_off < file_len {
        let opt_avail = size_opt.min(file_len - opt_off);
        let magic = read_u16_le(source, opt_off).unwrap_or(0);
        let (kind_str, dir_count_off, dirs_rel_off) = match magic {
            0x010B => ("PE32", 92u64, 96u64),
            0x020B => ("PE32+", 108u64, 112u64),
            _ => ("Unknown", 0u64, 0u64),
        };
        let entry_rva = read_u32_le(source, opt_off + 16).unwrap_or(0);
        let image_base = if magic == 0x020B {
            read_u64_le(source, opt_off + 24).unwrap_or(0)
        } else {
            read_u32_le(source, opt_off + 28).unwrap_or(0) as u64
        };

        let rva_count = if dirs_rel_off > 0 && opt_avail >= dirs_rel_off {
            // Entries past SizeOfOptionalHeader would be read from the section table.
            let fit = (opt_avail - dirs_rel_off) / 8;
            read_u32_le(source, opt_off + dir_count_off)
                .unwrap_or(0)
                .min(16)
                .min(u32::try_from(fit).unwrap_or(u32::MAX))
        } else {
            0
        };

        let summary = format!("{kind_str}, entry 0x{entry_rva:X}, base 0x{image_base:X}");
        if rva_count > 0 && opt_avail > dirs_rel_off {
            nodes.push(StructureNode::lazy(
                ids,
                "Optional Header",
                summary,
                opt_off,
                opt_avail,
                ColorTag::Metadata,
                0,
                ExpandToken::PeDataDirs {
                    offset: opt_off + dirs_rel_off,
                    count: rva_count,
                },
            ));
        } else {
            nodes.push(StructureNode::leaf(
                ids,
                "Optional Header",
                summary,
                opt_off,
                opt_avail,
                ColorTag::Metadata,
                0,
            ));
        }
    }

    let sec_table_off = opt_off.saturating_add(size_opt);
    let sec_table_len = (num_sections as u64).saturating_mul(40);
    if num_sections > 0 && sec_table_off < file_len {
        let avail = sec_table_len.min(file_len - sec_table_off);
        nodes.push(StructureNode::lazy(
            ids,
            "Section Table",
            format!("{num_sections} sections"),
            sec_table_off,
            avail,
            ColorTag::Table,
            0,
            ExpandToken::PeSections {
                table_offset: sec_table_off,
                count: num_sections,
            },
        ));
    }

    nodes
}

pub(crate) fn expand_data_dirs(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    offset: u64,
    count: u32,
    depth: usize,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let max = (count as usize).min(16).min(limits.max_nodes_per_expand);
    let mut children = Vec::new();
    for i in 0..max {
        let Some(entry_off) = offset.checked_add((i as u64) * 8) else {
            break;
        };
        if entry_off + 8 > file_len {
            break;
        }
        let Some(entry) = read_bytes::<8>(source, entry_off) else {
            break;
        };
        let rva = u32::from_le_bytes([entry[0], entry[1], entry[2], entry[3]]);
        let size = u32::from_le_bytes([entry[4], entry[5], entry[6], entry[7]]);
        if rva == 0 && size == 0 {
            continue;
        }
        let name = DATA_DIR_NAMES.get(i).copied().unwrap_or("Data Directory");
        children.push(StructureNode::leaf(
            ids,
            name,
            format!("RVA 0x{rva:X}, {size} B"),
            entry_off,
            8,
            ColorTag::Directory,
            depth,
        ));
    }
    children
}

pub(crate) fn expand_sections(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    table_offset: u64,
    count: u16,
    depth: usize,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let max = (count as usize).min(limits.max_nodes_per_expand);
    let mut children = Vec::new();

    for i in 0..max {
        let Some(sec_off) = table_offset.checked_add((i as u64) * 40) else {
            break;
        };
        if sec_off + 40 > file_len {
            break;
        }
        let Some(raw) = read_bytes::<40>(source, sec_off) else {
            break;
        };
        let name = format_ascii_fixed(&raw[0..8]);
        let virt_size = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        let virt_addr = u32::from_le_bytes([raw[12], raw[13], raw[14], raw[15]]);
        let raw_size = u32::from_le_bytes([raw[16], raw[17], raw[18], raw[19]]) as u64;
        let raw_ptr = u32::from_le_bytes([raw[20], raw[21], raw[22], raw[23]]) as u64;

        let mut sec_node = StructureNode::leaf(
            ids,
            if name.is_empty() {
                format!("Section #{i}")
            } else {
                name.clone()
            },
            format!("VA 0x{virt_addr:X} ({virt_size} B), Raw @ 0x{raw_ptr:X} ({raw_size} B)"),
            sec_off,
            40,
            ColorTag::Header,
            depth,
        );

        if raw_size > 0 && raw_ptr > 0 && raw_ptr < file_len && depth < limits.max_depth {
            let avail_raw = raw_size.min(file_len - raw_ptr);
            sec_node.children.push(StructureNode::leaf(
                ids,
                format!("{name} Raw Data"),
                format!("{avail_raw} bytes"),
                raw_ptr,
                avail_raw,
                ColorTag::Payload,
                depth + 1,
            ));
            sec_node.has_children = true;
            sec_node.children_loaded = true;
        }
        children.push(sec_node);
    }

    children
}

fn machine_name(machine: u16) -> &'static str {
    match machine {
        0x014C => "x86",
        0x8664 => "x86_64",
        0x01C4 => "ARMv7",
        0xAA64 => "ARM64",
        _ => "Other",
    }
}
