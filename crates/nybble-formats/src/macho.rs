use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{format_ascii_fixed, read_bytes, read_u32, read_u32_be, read_u64, read_u64_be};

const MH_MAGIC: u32 = 0xFEED_FACE;
const MH_CIGAM: u32 = 0xCEFA_EDFE;
const MH_MAGIC_64: u32 = 0xFEED_FACF;
const MH_CIGAM_64: u32 = 0xCFFA_EDFE;
const FAT_MAGIC: u32 = 0xCAFE_BABE;
const FAT_MAGIC_64: u32 = 0xCAFE_BABF;

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let file_len = source.len();
    if file_len < 8 {
        return Vec::new();
    }
    let Some(magic_be) = read_u32_be(source, 0) else {
        return Vec::new();
    };

    if matches!(magic_be, FAT_MAGIC | FAT_MAGIC_64) {
        let is_fat64 = magic_be == FAT_MAGIC_64;
        let nfat = read_u32_be(source, 4).unwrap_or(0);
        if !(1..=64).contains(&nfat) {
            return Vec::new();
        }
        let entry_size = if is_fat64 { 32u64 } else { 20u64 };
        let header_len = 8u64
            .saturating_add((nfat as u64).saturating_mul(entry_size))
            .min(file_len);
        let mut nodes = vec![StructureNode::leaf(
            ids,
            if is_fat64 {
                "Fat Header (64-bit)"
            } else {
                "Fat Header"
            },
            format!("{nfat} architectures"),
            0,
            header_len,
            ColorTag::Header,
            0,
        )];

        let max_arches = (nfat as usize).min(limits.max_nodes_per_expand);
        for i in 0..max_arches {
            let entry_off = 8u64 + (i as u64) * entry_size;
            if entry_off + entry_size > file_len {
                break;
            }
            let cputype = read_u32_be(source, entry_off).unwrap_or(0);
            let (slice_off, slice_size) = if is_fat64 {
                (
                    read_u64_be(source, entry_off + 8).unwrap_or(0),
                    read_u64_be(source, entry_off + 16).unwrap_or(0),
                )
            } else {
                (
                    read_u32_be(source, entry_off + 8).unwrap_or(0) as u64,
                    read_u32_be(source, entry_off + 12).unwrap_or(0) as u64,
                )
            };

            if slice_off < file_len && slice_size > 0 {
                let avail = slice_size.min(file_len - slice_off);
                nodes.push(StructureNode::lazy(
                    ids,
                    format!("Slice #{i} ({})", cpu_type_name(cputype)),
                    format!("offset 0x{slice_off:X}, {avail} B"),
                    slice_off,
                    avail,
                    ColorTag::Directory,
                    0,
                    ExpandToken::MachoThinRoot {
                        base_offset: slice_off,
                        slice_size: avail,
                    },
                ));
            }
        }
        return nodes;
    }

    expand_thin_root(source, ids, 0, file_len, 0)
}

pub(crate) fn expand_thin_root(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    base_offset: u64,
    slice_size: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let slice_end = base_offset.saturating_add(slice_size).min(source.len());
    if base_offset + 28 > slice_end {
        return Vec::new();
    }
    let Some(magic_be) = read_u32_be(source, base_offset) else {
        return Vec::new();
    };
    let (is_64, is_le) = match magic_be {
        MH_MAGIC => (false, false),
        MH_CIGAM => (false, true),
        MH_MAGIC_64 => (true, false),
        MH_CIGAM_64 => (true, true),
        _ => return Vec::new(),
    };

    let hdr_len = if is_64 { 32u64 } else { 28u64 };
    if base_offset + hdr_len > slice_end {
        return Vec::new();
    }

    let cputype = read_u32(source, base_offset + 4, is_le).unwrap_or(0);
    let filetype = read_u32(source, base_offset + 12, is_le).unwrap_or(0);
    let ncmds = read_u32(source, base_offset + 16, is_le).unwrap_or(0);
    let sizeofcmds = read_u32(source, base_offset + 20, is_le).unwrap_or(0);

    let mut nodes = vec![StructureNode::leaf(
        ids,
        "Mach-O Header",
        format!(
            "{} {}, {}, {} load cmds",
            if is_64 { "64-bit" } else { "32-bit" },
            cpu_type_name(cputype),
            mach_filetype_name(filetype),
            ncmds
        ),
        base_offset,
        hdr_len,
        ColorTag::Header,
        depth,
    )];

    let cmds_off = base_offset.saturating_add(hdr_len);
    if ncmds > 0 && sizeofcmds > 0 && cmds_off < slice_end {
        let avail_cmds = (sizeofcmds as u64).min(slice_end - cmds_off);
        nodes.push(StructureNode::lazy(
            ids,
            "Load Commands",
            format!("{ncmds} commands, {avail_cmds} B"),
            cmds_off,
            avail_cmds,
            ColorTag::Directory,
            depth,
            ExpandToken::MachoLoadCommands {
                offset: cmds_off,
                ncmds,
                sizeofcmds,
                is_64,
                is_le,
                base_offset,
            },
        ));
    }

    nodes
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn expand_load_commands(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    offset: u64,
    ncmds: u32,
    sizeofcmds: u32,
    _is_64: bool,
    is_le: bool,
    base_offset: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let cmds_end = offset.saturating_add(sizeofcmds as u64).min(file_len);
    let max = (ncmds as usize).min(limits.max_nodes_per_expand);
    let mut cursor = offset;
    let mut children = Vec::new();

    for _ in 0..max {
        if cursor + 8 > cmds_end {
            break;
        }
        let cmd = read_u32(source, cursor, is_le).unwrap_or(0);
        let cmdsize = read_u32(source, cursor + 4, is_le).unwrap_or(0) as u64;
        if cmdsize < 8 || cursor.saturating_add(cmdsize) > cmds_end {
            break;
        }

        match cmd {
            0x01 | 0x19 => {
                // LC_SEGMENT / LC_SEGMENT_64
                let seg_is_64 = cmd == 0x19;
                let hdr_size = if seg_is_64 { 72u64 } else { 56u64 };
                if cmdsize >= hdr_size {
                    let segname = read_bytes::<16>(source, cursor + 8)
                        .map(|b| format_ascii_fixed(&b))
                        .unwrap_or_else(|| "<seg>".to_owned());
                    let (fileoff, filesize, nsects) = if seg_is_64 {
                        (
                            read_u64(source, cursor + 40, is_le).unwrap_or(0),
                            read_u64(source, cursor + 48, is_le).unwrap_or(0),
                            read_u32(source, cursor + 64, is_le).unwrap_or(0),
                        )
                    } else {
                        (
                            read_u32(source, cursor + 32, is_le).unwrap_or(0) as u64,
                            read_u32(source, cursor + 36, is_le).unwrap_or(0) as u64,
                            read_u32(source, cursor + 48, is_le).unwrap_or(0),
                        )
                    };
                    // Section headers live inside the load command: show only those that fit.
                    let sect_hdr_size = if seg_is_64 { 80u64 } else { 68u64 };
                    let fit = (cmdsize - hdr_size) / sect_hdr_size;
                    let shown = u32::try_from(fit).unwrap_or(u32::MAX).min(nsects);
                    let fit_note = if shown < nsects {
                        format!(" (only {shown} fit in cmdsize)")
                    } else {
                        String::new()
                    };
                    let summary = format!(
                        "file @ 0x{:X} ({filesize} B), {nsects} sections{fit_note}",
                        base_offset.saturating_add(fileoff)
                    );
                    if shown > 0 {
                        children.push(StructureNode::lazy(
                            ids,
                            format!("LC_SEGMENT{} {segname}", if seg_is_64 { "_64" } else { "" }),
                            summary,
                            cursor,
                            cmdsize,
                            ColorTag::Table,
                            depth,
                            ExpandToken::MachoSegmentSections {
                                offset: cursor + hdr_size,
                                nsects: shown,
                                is_64: seg_is_64,
                                is_le,
                                base_offset,
                            },
                        ));
                    } else {
                        children.push(StructureNode::leaf(
                            ids,
                            format!("LC_SEGMENT{} {segname}", if seg_is_64 { "_64" } else { "" }),
                            summary,
                            cursor,
                            cmdsize,
                            ColorTag::Table,
                            depth,
                        ));
                    }
                }
            }
            _ => {
                children.push(StructureNode::leaf(
                    ids,
                    load_cmd_name(cmd),
                    format!("{cmdsize} bytes"),
                    cursor,
                    cmdsize,
                    ColorTag::Metadata,
                    depth,
                ));
            }
        }

        cursor = cursor.saturating_add(cmdsize);
    }

    children
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn expand_segment_sections(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    offset: u64,
    nsects: u32,
    is_64: bool,
    is_le: bool,
    base_offset: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let sect_hdr_size = if is_64 { 80u64 } else { 68u64 };
    let max = (nsects as usize).min(limits.max_nodes_per_expand);
    let mut children = Vec::new();

    for i in 0..max {
        let Some(sec_off) = offset.checked_add((i as u64) * sect_hdr_size) else {
            break;
        };
        if sec_off.saturating_add(sect_hdr_size) > file_len {
            break;
        }
        let sectname = read_bytes::<16>(source, sec_off)
            .map(|b| format_ascii_fixed(&b))
            .unwrap_or_else(|| format!("sect#{i}"));
        let segname = read_bytes::<16>(source, sec_off + 16)
            .map(|b| format_ascii_fixed(&b))
            .unwrap_or_default();
        let (size, file_offset) = if is_64 {
            (
                read_u64(source, sec_off + 40, is_le).unwrap_or(0),
                read_u32(source, sec_off + 48, is_le).unwrap_or(0) as u64,
            )
        } else {
            (
                read_u32(source, sec_off + 36, is_le).unwrap_or(0) as u64,
                read_u32(source, sec_off + 40, is_le).unwrap_or(0) as u64,
            )
        };

        let abs_data_off = base_offset.saturating_add(file_offset);
        let mut node = StructureNode::leaf(
            ids,
            format!("{segname},{sectname}"),
            format!("file @ 0x{abs_data_off:X} ({size} B)"),
            sec_off,
            sect_hdr_size,
            ColorTag::Header,
            depth,
        );
        if size > 0 && file_offset > 0 && abs_data_off < file_len && depth < limits.max_depth {
            let avail = size.min(file_len - abs_data_off);
            node.children.push(StructureNode::leaf(
                ids,
                format!("{sectname} Data"),
                format!("{avail} bytes"),
                abs_data_off,
                avail,
                ColorTag::Payload,
                depth + 1,
            ));
            node.has_children = true;
            node.children_loaded = true;
        }
        children.push(node);
    }

    children
}

fn cpu_type_name(cpu: u32) -> &'static str {
    match cpu {
        7 => "x86",
        0x0100_0007 => "x86_64",
        12 => "ARM",
        0x0100_000C => "arm64",
        0x0200_000C => "arm64_32",
        _ => "Other",
    }
}

fn mach_filetype_name(ft: u32) -> &'static str {
    match ft {
        1 => "OBJECT",
        2 => "EXECUTE",
        6 => "DYLIB",
        7 => "DYLINKER",
        8 => "BUNDLE",
        10 => "DSYM",
        _ => "OTHER",
    }
}

fn load_cmd_name(cmd: u32) -> String {
    match cmd {
        0x02 => "LC_SYMTAB".to_owned(),
        0x0B => "LC_DYSYMTAB".to_owned(),
        0x0C => "LC_LOAD_DYLIB".to_owned(),
        0x0D => "LC_ID_DYLIB".to_owned(),
        0x0E => "LC_LOAD_DYLINKER".to_owned(),
        0x1B => "LC_UUID".to_owned(),
        0x1D => "LC_CODE_SIGNATURE".to_owned(),
        0x22 | 0x8000_0022 => "LC_DYLD_INFO".to_owned(),
        0x24 => "LC_VERSION_MIN_MACOSX".to_owned(),
        0x26 => "LC_FUNCTION_STARTS".to_owned(),
        0x29 => "LC_DATA_IN_CODE".to_owned(),
        0x32 => "LC_BUILD_VERSION".to_owned(),
        0x8000_0028 => "LC_MAIN".to_owned(),
        0x8000_0033 => "LC_DYLD_EXPORTS_TRIE".to_owned(),
        0x8000_0034 => "LC_DYLD_CHAINED_FIXUPS".to_owned(),
        _ => format!("LC_0x{cmd:X}"),
    }
}
