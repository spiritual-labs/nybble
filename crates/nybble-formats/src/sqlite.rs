use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{read_bytes, read_u16_be, read_u32_be};

const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    _limits: &ParseLimits,
) -> Vec<StructureNode> {
    let file_len = source.len();
    if file_len < 100 || read_bytes::<16>(source, 0).as_ref() != Some(SQLITE_MAGIC) {
        return Vec::new();
    }

    let raw_page_size = read_u16_be(source, 16).unwrap_or(0);
    let page_size = if raw_page_size == 1 {
        65_536u64
    } else {
        raw_page_size as u64
    };
    if !(512..=65_536).contains(&page_size) || !page_size.is_power_of_two() {
        return vec![StructureNode::leaf(
            ids,
            "SQLite Header",
            format!("Invalid page size ({raw_page_size})"),
            0,
            100,
            ColorTag::Header,
            0,
        )];
    }

    let hdr_pages = read_u32_be(source, 28).unwrap_or(0) as u64;
    let file_pages = file_len / page_size;
    let page_count = if hdr_pages > 0 {
        hdr_pages.min(file_pages.max(1))
    } else {
        file_pages.max(1)
    };
    let encoding = encoding_name(read_u32_be(source, 56).unwrap_or(1));

    vec![
        StructureNode::lazy(
            ids,
            "SQLite Header",
            format!("page {page_size} B, {page_count} pages, {encoding}"),
            0,
            100,
            ColorTag::Header,
            0,
            ExpandToken::SqliteHeader,
        ),
        StructureNode::lazy(
            ids,
            "Database Pages",
            format!("{page_count} pages ({page_size} B each)"),
            0,
            file_len,
            ColorTag::Directory,
            0,
            ExpandToken::SqlitePages {
                page_size,
                page_count,
            },
        ),
    ]
}

pub(crate) fn expand_header(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    depth: usize,
) -> Vec<StructureNode> {
    if source.len() < 100 {
        return Vec::new();
    }
    let raw_page_size = read_u16_be(source, 16).unwrap_or(0);
    let page_size = if raw_page_size == 1 {
        65_536u32
    } else {
        raw_page_size as u32
    };
    let write_ver = read_bytes::<1>(source, 18).map(|b| b[0]).unwrap_or(0);
    let read_ver = read_bytes::<1>(source, 19).map(|b| b[0]).unwrap_or(0);
    let db_pages = read_u32_be(source, 28).unwrap_or(0);
    let freelist_trunk = read_u32_be(source, 32).unwrap_or(0);
    let freelist_count = read_u32_be(source, 36).unwrap_or(0);
    let schema_cookie = read_u32_be(source, 40).unwrap_or(0);
    let encoding = read_u32_be(source, 56).unwrap_or(0);
    let user_version = read_u32_be(source, 60).unwrap_or(0);
    let sqlite_ver = read_u32_be(source, 96).unwrap_or(0);

    vec![
        StructureNode::leaf(
            ids,
            "Magic String",
            "SQLite format 3\\0",
            0,
            16,
            ColorTag::Signature,
            depth,
        ),
        StructureNode::leaf(
            ids,
            "Page Size",
            format!("{page_size} bytes"),
            16,
            2,
            ColorTag::Header,
            depth,
        ),
        StructureNode::leaf(
            ids,
            "Format Versions",
            format!("write={write_ver}, read={read_ver}"),
            18,
            2,
            ColorTag::Metadata,
            depth,
        ),
        StructureNode::leaf(
            ids,
            "Database Size (Pages)",
            format!("{db_pages}"),
            28,
            4,
            ColorTag::Metadata,
            depth,
        ),
        StructureNode::leaf(
            ids,
            "Freelist",
            format!("trunk={freelist_trunk}, count={freelist_count}"),
            32,
            8,
            ColorTag::Table,
            depth,
        ),
        StructureNode::leaf(
            ids,
            "Schema Cookie",
            format!("0x{schema_cookie:08X}"),
            40,
            4,
            ColorTag::Metadata,
            depth,
        ),
        StructureNode::leaf(
            ids,
            "Text Encoding",
            format!("{} ({encoding})", encoding_name(encoding)),
            56,
            4,
            ColorTag::Metadata,
            depth,
        ),
        StructureNode::leaf(
            ids,
            "User Version",
            format!("{user_version}"),
            60,
            4,
            ColorTag::Metadata,
            depth,
        ),
        StructureNode::leaf(
            ids,
            "SQLite Version Number",
            format!("{sqlite_ver}"),
            96,
            4,
            ColorTag::Footer,
            depth,
        ),
    ]
}

pub(crate) fn expand_pages(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    page_size: u64,
    page_count: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let max_pages = usize::try_from(page_count)
        .unwrap_or(usize::MAX)
        .min(limits.max_nodes_per_expand);
    let mut children = Vec::with_capacity(max_pages);

    for idx in 0..max_pages {
        let page_num = (idx as u64) + 1;
        let Some(page_off) = (idx as u64).checked_mul(page_size) else {
            break;
        };
        if page_off >= file_len {
            break;
        }
        let page_len = page_size.min(file_len - page_off);
        let hdr_off = if page_num == 1 {
            page_off.saturating_add(100)
        } else {
            page_off
        };
        let page_type = if hdr_off < file_len {
            read_bytes::<1>(source, hdr_off).map(|b| b[0]).unwrap_or(0)
        } else {
            0
        };

        if let Some(kind_name) = btree_page_kind(page_type)
            && hdr_off
                .checked_add(8)
                .is_some_and(|e| e <= page_off.saturating_add(page_len))
        {
            let cell_count = hdr_off
                .checked_add(3)
                .and_then(|o| read_u16_be(source, o))
                .unwrap_or(0);
            children.push(StructureNode::lazy(
                ids,
                format!("Page #{page_num} ({kind_name})"),
                format!("{cell_count} cells, {page_len} B"),
                page_off,
                page_len,
                ColorTag::Table,
                depth,
                ExpandToken::SqliteBtreePage {
                    page_offset: page_off,
                    hdr_offset: hdr_off,
                    page_len,
                },
            ));
        } else {
            children.push(StructureNode::leaf(
                ids,
                format!("Page #{page_num}"),
                format!("raw / overflow (0x{page_type:02X}), {page_len} B"),
                page_off,
                page_len,
                ColorTag::Payload,
                depth,
            ));
        }
    }

    children
}

pub(crate) fn expand_btree_page(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    page_offset: u64,
    hdr_offset: u64,
    page_len: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let page_end = page_offset.saturating_add(page_len).min(source.len());
    let Some(hdr_head) = read_bytes::<8>(source, hdr_offset) else {
        return Vec::new();
    };
    let page_type = hdr_head[0];
    let is_interior = matches!(page_type, 0x02 | 0x05);
    let hdr_len = if is_interior { 12u64 } else { 8u64 };
    let Some(ptr_off) = hdr_offset.checked_add(hdr_len) else {
        return Vec::new();
    };
    if ptr_off > page_end {
        return Vec::new();
    }

    let first_freeblock = u16::from_be_bytes([hdr_head[1], hdr_head[2]]);
    let cell_count = u16::from_be_bytes([hdr_head[3], hdr_head[4]]);
    let raw_cell_off = u16::from_be_bytes([hdr_head[5], hdr_head[6]]);
    let cell_area_rel = if raw_cell_off == 0 {
        65_536u64
    } else {
        raw_cell_off as u64
    };

    let mut nodes = vec![StructureNode::leaf(
        ids,
        "B-tree Page Header",
        format!(
            "{}, {cell_count} cells, freeblock {first_freeblock}",
            btree_page_kind(page_type).unwrap_or("B-tree")
        ),
        hdr_offset,
        hdr_len,
        ColorTag::Header,
        depth,
    )];

    let ptr_len = (cell_count as u64).saturating_mul(2);
    if ptr_len > 0 && ptr_off < page_end {
        let avail = ptr_len.min(page_end - ptr_off);
        nodes.push(StructureNode::leaf(
            ids,
            "Cell Pointer Array",
            format!("{cell_count} offsets ({avail} B)"),
            ptr_off,
            avail,
            ColorTag::Table,
            depth,
        ));
    }

    if let Some(content_off) = page_offset.checked_add(cell_area_rel)
        && content_off < page_end
    {
        let content_len = page_end - content_off;
        nodes.push(StructureNode::leaf(
            ids,
            "Cell Content Area",
            format!("{content_len} bytes"),
            content_off,
            content_len,
            ColorTag::Payload,
            depth,
        ));
    }

    nodes
}

fn btree_page_kind(tag: u8) -> Option<&'static str> {
    match tag {
        0x02 => Some("Interior Index"),
        0x05 => Some("Interior Table"),
        0x0A => Some("Leaf Index"),
        0x0D => Some("Leaf Table"),
        _ => None,
    }
}

fn encoding_name(code: u32) -> &'static str {
    match code {
        1 => "UTF-8",
        2 => "UTF-16le",
        3 => "UTF-16be",
        _ => "Unknown",
    }
}
