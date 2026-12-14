use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{read_bytes, read_cstr_bounded, read_u16, read_u32, read_u64};

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    _limits: &ParseLimits,
) -> Vec<StructureNode> {
    let file_len = source.len();
    if file_len < 52 {
        return Vec::new();
    }
    let Some(ident) = read_bytes::<16>(source, 0) else {
        return Vec::new();
    };
    if ident[..4] != [0x7F, b'E', b'L', b'F'] {
        return Vec::new();
    }

    let is_64 = match ident[4] {
        1 => false,
        2 => true,
        _ => return Vec::new(),
    };
    let is_le = match ident[5] {
        1 => true,
        2 => false,
        _ => return Vec::new(),
    };

    let hdr_len = if is_64 { 64u64 } else { 52u64 };
    if file_len < hdr_len {
        return Vec::new();
    }

    let e_type = read_u16(source, 16, is_le).unwrap_or(0);
    let e_machine = read_u16(source, 18, is_le).unwrap_or(0);
    let (e_entry, e_phoff, e_shoff, e_phentsize, e_phnum, e_shentsize, e_shnum, e_shstrndx) =
        if is_64 {
            (
                read_u64(source, 24, is_le).unwrap_or(0),
                read_u64(source, 32, is_le).unwrap_or(0),
                read_u64(source, 40, is_le).unwrap_or(0),
                read_u16(source, 54, is_le).unwrap_or(0),
                read_u16(source, 56, is_le).unwrap_or(0),
                read_u16(source, 58, is_le).unwrap_or(0),
                read_u16(source, 60, is_le).unwrap_or(0),
                read_u16(source, 62, is_le).unwrap_or(0),
            )
        } else {
            (
                read_u32(source, 24, is_le).unwrap_or(0) as u64,
                read_u32(source, 28, is_le).unwrap_or(0) as u64,
                read_u32(source, 32, is_le).unwrap_or(0) as u64,
                read_u16(source, 42, is_le).unwrap_or(0),
                read_u16(source, 44, is_le).unwrap_or(0),
                read_u16(source, 46, is_le).unwrap_or(0),
                read_u16(source, 48, is_le).unwrap_or(0),
                read_u16(source, 50, is_le).unwrap_or(0),
            )
        };

    let bits = if is_64 { "ELF64" } else { "ELF32" };
    let endian = if is_le { "LE" } else { "BE" };

    let mut nodes = vec![StructureNode::leaf(
        ids,
        "ELF Header",
        format!(
            "{bits} {endian}, {}, {}, entry 0x{e_entry:X}",
            elf_type_name(e_type),
            elf_machine_name(e_machine)
        ),
        0,
        hdr_len,
        ColorTag::Header,
        0,
    )];

    if e_phnum > 0 && e_phoff > 0 && e_phoff < file_len && e_phentsize > 0 {
        let ph_size = (e_phnum as u64)
            .saturating_mul(e_phentsize as u64)
            .min(file_len - e_phoff);
        nodes.push(StructureNode::lazy(
            ids,
            "Program Headers",
            format!("{e_phnum} segments"),
            e_phoff,
            ph_size,
            ColorTag::Table,
            0,
            ExpandToken::ElfProgramHeaders {
                offset: e_phoff,
                entsize: e_phentsize,
                count: e_phnum,
                is_64,
                is_le,
            },
        ));
    }

    if e_shnum > 0 && e_shoff > 0 && e_shoff < file_len && e_shentsize > 0 {
        let sh_size = (e_shnum as u64)
            .saturating_mul(e_shentsize as u64)
            .min(file_len - e_shoff);
        nodes.push(StructureNode::lazy(
            ids,
            "Section Headers",
            format!("{e_shnum} sections"),
            e_shoff,
            sh_size,
            ColorTag::Table,
            0,
            ExpandToken::ElfSectionHeaders {
                offset: e_shoff,
                entsize: e_shentsize,
                count: e_shnum,
                shstrndx: e_shstrndx,
                is_64,
                is_le,
            },
        ));
    }

    nodes
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn expand_program_headers(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    offset: u64,
    entsize: u16,
    count: u16,
    is_64: bool,
    is_le: bool,
    depth: usize,
) -> Vec<StructureNode> {
    let min_size = if is_64 { 56u64 } else { 32u64 };
    if (entsize as u64) < min_size {
        return Vec::new();
    }
    let file_len = source.len();
    let max = (count as usize).min(limits.max_nodes_per_expand);
    let mut children = Vec::new();

    for i in 0..max {
        let Some(ph_off) = offset.checked_add((i as u64) * (entsize as u64)) else {
            break;
        };
        if ph_off.saturating_add(min_size) > file_len {
            break;
        }
        let p_type = read_u32(source, ph_off, is_le).unwrap_or(0);
        let (p_offset, p_vaddr, p_filesz) = if is_64 {
            (
                read_u64(source, ph_off + 8, is_le).unwrap_or(0),
                read_u64(source, ph_off + 16, is_le).unwrap_or(0),
                read_u64(source, ph_off + 32, is_le).unwrap_or(0),
            )
        } else {
            (
                read_u32(source, ph_off + 4, is_le).unwrap_or(0) as u64,
                read_u32(source, ph_off + 8, is_le).unwrap_or(0) as u64,
                read_u32(source, ph_off + 16, is_le).unwrap_or(0) as u64,
            )
        };

        let mut node = StructureNode::leaf(
            ids,
            format!("PHDR #{i} ({})", ph_type_name(p_type)),
            format!("file @ 0x{p_offset:X} ({p_filesz} B), vaddr 0x{p_vaddr:X}"),
            ph_off,
            entsize as u64,
            ColorTag::Header,
            depth,
        );
        if p_filesz > 0 && p_offset < file_len && depth < limits.max_depth {
            let avail = p_filesz.min(file_len - p_offset);
            node.children.push(StructureNode::leaf(
                ids,
                "Segment Data",
                format!("{avail} bytes"),
                p_offset,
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

#[allow(clippy::too_many_arguments)]
pub(crate) fn expand_section_headers(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    offset: u64,
    entsize: u16,
    count: u16,
    shstrndx: u16,
    is_64: bool,
    is_le: bool,
    depth: usize,
) -> Vec<StructureNode> {
    let min_size = if is_64 { 64u64 } else { 40u64 };
    if (entsize as u64) < min_size {
        return Vec::new();
    }
    let file_len = source.len();

    // Locate .shstrtab if valid
    let shstr_range: Option<(u64, u64)> = if shstrndx < count {
        offset
            .checked_add((shstrndx as u64) * (entsize as u64))
            .filter(|&off| off.saturating_add(min_size) <= file_len)
            .and_then(|shstr_off| {
                let (off, sz) = if is_64 {
                    (
                        read_u64(source, shstr_off + 24, is_le)?,
                        read_u64(source, shstr_off + 32, is_le)?,
                    )
                } else {
                    (
                        read_u32(source, shstr_off + 16, is_le)? as u64,
                        read_u32(source, shstr_off + 20, is_le)? as u64,
                    )
                };
                (off < file_len).then(|| (off, sz.min(file_len - off)))
            })
    } else {
        None
    };

    let max = (count as usize).min(limits.max_nodes_per_expand);
    let mut children = Vec::new();

    for i in 0..max {
        let Some(sh_off) = offset.checked_add((i as u64) * (entsize as u64)) else {
            break;
        };
        if sh_off.saturating_add(min_size) > file_len {
            break;
        }
        let sh_name = read_u32(source, sh_off, is_le).unwrap_or(0) as u64;
        let sh_type = read_u32(source, sh_off + 4, is_le).unwrap_or(0);
        let (sec_off, sec_size) = if is_64 {
            (
                read_u64(source, sh_off + 24, is_le).unwrap_or(0),
                read_u64(source, sh_off + 32, is_le).unwrap_or(0),
            )
        } else {
            (
                read_u32(source, sh_off + 16, is_le).unwrap_or(0) as u64,
                read_u32(source, sh_off + 20, is_le).unwrap_or(0) as u64,
            )
        };

        let name = shstr_range
            .and_then(|(str_off, str_sz)| {
                if sh_name < str_sz {
                    let max_len = (str_sz - sh_name).min(128) as usize;
                    read_cstr_bounded(source, str_off + sh_name, max_len)
                } else {
                    None
                }
            })
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("Section #{i}"));

        let mut node = StructureNode::leaf(
            ids,
            name.clone(),
            format!("{} @ 0x{sec_off:X} ({sec_size} B)", sh_type_name(sh_type)),
            sh_off,
            entsize as u64,
            ColorTag::Header,
            depth,
        );
        // SHT_NOBITS == 8 occupies no file space
        if sh_type != 8 && sec_size > 0 && sec_off < file_len && depth < limits.max_depth {
            let avail = sec_size.min(file_len - sec_off);
            node.children.push(StructureNode::leaf(
                ids,
                format!("{name} Data"),
                format!("{avail} bytes"),
                sec_off,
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

fn elf_type_name(t: u16) -> &'static str {
    match t {
        1 => "REL",
        2 => "EXEC",
        3 => "DYN",
        4 => "CORE",
        _ => "OTHER",
    }
}

fn elf_machine_name(m: u16) -> &'static str {
    match m {
        3 => "x86",
        40 => "ARM",
        62 => "x86_64",
        183 => "AArch64",
        243 => "RISC-V",
        _ => "Unknown",
    }
}

fn ph_type_name(t: u32) -> &'static str {
    match t {
        0 => "NULL",
        1 => "LOAD",
        2 => "DYNAMIC",
        3 => "INTERP",
        4 => "NOTE",
        6 => "PHDR",
        7 => "TLS",
        0x6474_E550 => "GNU_EH_FRAME",
        0x6474_E551 => "GNU_STACK",
        0x6474_E552 => "GNU_RELRO",
        _ => "OTHER",
    }
}

fn sh_type_name(t: u32) -> &'static str {
    match t {
        0 => "NULL",
        1 => "PROGBITS",
        2 => "SYMTAB",
        3 => "STRTAB",
        4 => "RELA",
        5 => "HASH",
        6 => "DYNAMIC",
        7 => "NOTE",
        8 => "NOBITS",
        9 => "REL",
        11 => "DYNSYM",
        _ => "OTHER",
    }
}
