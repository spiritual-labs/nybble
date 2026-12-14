use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::{read_bytes, read_u16_le, read_u32_le, read_u64_le, read_vec_bounded};

const EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x05, 0x06];
const ZIP64_LOCATOR_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x07];
const ZIP64_EOCD_SIG: [u8; 4] = [0x50, 0x4B, 0x06, 0x06];
const CD_HEADER_SIG: [u8; 4] = [0x50, 0x4B, 0x01, 0x02];
const LOCAL_HEADER_SIG: [u8; 4] = [0x50, 0x4B, 0x03, 0x04];

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let file_len = source.len();
    if file_len < 22 {
        return parse_local_fallback(source, ids, limits);
    }

    let scan_len = file_len.min(limits.max_eocd_scan.max(22)) as usize;
    let scan_start = file_len - scan_len as u64;
    let Some(tail) = read_vec_bounded(source, scan_start, scan_len) else {
        return Vec::new();
    };

    let Some(rel_eocd) = find_eocd(&tail) else {
        return parse_local_fallback(source, ids, limits);
    };

    let eocd_offset = scan_start + rel_eocd as u64;
    let Some(eocd) = read_bytes::<22>(source, eocd_offset) else {
        return Vec::new();
    };

    let entries_16 = u16::from_le_bytes([eocd[10], eocd[11]]) as u64;
    let cd_size_32 = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
    let cd_offset_32 = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;
    let comment_len = u16::from_le_bytes([eocd[20], eocd[21]]) as u64;
    let eocd_total_len = (22u64 + comment_len).min(file_len - eocd_offset);

    let mut total_entries = entries_16;
    let mut cd_size = cd_size_32;
    let mut cd_offset = cd_offset_32;
    let mut zip64_nodes = Vec::new();

    if eocd_offset >= 20
        && let Some(loc) = read_bytes::<20>(source, eocd_offset - 20)
        && loc[..4] == ZIP64_LOCATOR_SIG
    {
        let loc_offset = eocd_offset - 20;
        let z64_eocd_off = u64::from_le_bytes([
            loc[8], loc[9], loc[10], loc[11], loc[12], loc[13], loc[14], loc[15],
        ]);
        if let Some(z64) = read_bytes::<56>(source, z64_eocd_off)
            && z64[..4] == ZIP64_EOCD_SIG
        {
            let record_size = u64::from_le_bytes([
                z64[4], z64[5], z64[6], z64[7], z64[8], z64[9], z64[10], z64[11],
            ]);
            let z64_entries = u64::from_le_bytes([
                z64[32], z64[33], z64[34], z64[35], z64[36], z64[37], z64[38], z64[39],
            ]);
            let z64_cd_size = u64::from_le_bytes([
                z64[40], z64[41], z64[42], z64[43], z64[44], z64[45], z64[46], z64[47],
            ]);
            let z64_cd_off = u64::from_le_bytes([
                z64[48], z64[49], z64[50], z64[51], z64[52], z64[53], z64[54], z64[55],
            ]);

            if entries_16 == 0xFFFF {
                total_entries = z64_entries;
            }
            if cd_size_32 == 0xFFFF_FFFF {
                cd_size = z64_cd_size;
            }
            if cd_offset_32 == 0xFFFF_FFFF {
                cd_offset = z64_cd_off;
            }

            let z64_len = record_size
                .saturating_add(12)
                .min(file_len.saturating_sub(z64_eocd_off));
            zip64_nodes.push(StructureNode::leaf(
                ids,
                "ZIP64 EOCD",
                format!("{z64_entries} entries"),
                z64_eocd_off,
                z64_len,
                ColorTag::Footer,
                0,
            ));
        }
        zip64_nodes.push(StructureNode::leaf(
            ids,
            "ZIP64 EOCD Locator",
            format!("EOCD @ 0x{z64_eocd_off:X}"),
            loc_offset,
            20,
            ColorTag::Footer,
            0,
        ));
    }

    let mut roots = Vec::new();
    if cd_offset < file_len && cd_size > 0 {
        let clamped_cd_size = cd_size.min(file_len - cd_offset);
        roots.push(StructureNode::lazy(
            ids,
            "Central Directory",
            format!("{total_entries} entries, {clamped_cd_size} B"),
            cd_offset,
            clamped_cd_size,
            ColorTag::Directory,
            0,
            ExpandToken::ZipCentralDir {
                cd_offset,
                cd_size: clamped_cd_size,
                entry_count: total_entries,
            },
        ));
    }

    roots.extend(zip64_nodes);
    roots.push(StructureNode::leaf(
        ids,
        "End of Central Directory",
        format!("{total_entries} entries"),
        eocd_offset,
        eocd_total_len,
        ColorTag::Footer,
        0,
    ));

    roots
}

fn find_eocd(tail: &[u8]) -> Option<usize> {
    if tail.len() < 22 {
        return None;
    }
    for idx in (0..=tail.len() - 22).rev() {
        if tail[idx..idx + 4] == EOCD_SIG {
            let comment_len = u16::from_le_bytes([tail[idx + 20], tail[idx + 21]]) as usize;
            if idx + 22 + comment_len == tail.len() {
                return Some(idx);
            }
        }
    }
    None
}

fn parse_local_fallback(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let mut offset = 0u64;
    let mut nodes = Vec::new();
    let mut count = 0usize;

    while offset + 30 <= file_len && count < limits.max_nodes_per_expand {
        let Some(hdr) = read_bytes::<30>(source, offset) else {
            break;
        };
        if hdr[..4] != LOCAL_HEADER_SIG {
            break;
        }
        let comp_size = u32::from_le_bytes([hdr[18], hdr[19], hdr[20], hdr[21]]) as u64;
        let name_len = u16::from_le_bytes([hdr[26], hdr[27]]) as u64;
        let extra_len = u16::from_le_bytes([hdr[28], hdr[29]]) as u64;
        let name = read_vec_bounded(source, offset + 30, name_len.min(256) as usize)
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_else(|| "<entry>".to_owned());

        let Some(total_len) = 30u64
            .checked_add(name_len)
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comp_size))
        else {
            break;
        };
        let avail = total_len.min(file_len - offset);
        nodes.push(StructureNode::lazy(
            ids,
            name,
            format!("{comp_size} B compressed"),
            offset,
            avail,
            ColorTag::Header,
            0,
            ExpandToken::ZipLocalEntry {
                local_header_offset: offset,
                compressed_size: comp_size,
            },
        ));
        count += 1;
        if total_len == 0 {
            break;
        }
        let Some(next) = offset.checked_add(total_len) else {
            break;
        };
        offset = next;
    }
    nodes
}

pub(crate) fn expand_central_dir(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    cd_offset: u64,
    cd_size: u64,
    entry_count: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let cd_end = cd_offset.saturating_add(cd_size).min(file_len);
    let max_entries = usize::try_from(entry_count)
        .unwrap_or(usize::MAX)
        .min(limits.max_nodes_per_expand);
    let mut cursor = cd_offset;
    let mut children = Vec::new();

    for _ in 0..max_entries {
        if cursor + 46 > cd_end {
            break;
        }
        let Some(hdr) = read_bytes::<46>(source, cursor) else {
            break;
        };
        if hdr[..4] != CD_HEADER_SIG {
            break;
        }
        let method = u16::from_le_bytes([hdr[10], hdr[11]]);
        let mut comp_size = u32::from_le_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]) as u64;
        let mut uncomp_size = u32::from_le_bytes([hdr[24], hdr[25], hdr[26], hdr[27]]) as u64;
        let name_len = u16::from_le_bytes([hdr[28], hdr[29]]) as u64;
        let extra_len = u16::from_le_bytes([hdr[30], hdr[31]]) as u64;
        let comment_len = u16::from_le_bytes([hdr[32], hdr[33]]) as u64;
        let mut local_off = u32::from_le_bytes([hdr[42], hdr[43], hdr[44], hdr[45]]) as u64;

        let name = read_vec_bounded(source, cursor + 46, name_len.min(512) as usize)
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_else(|| "<unnamed>".to_owned());

        let extra_off = cursor.saturating_add(46).saturating_add(name_len);
        if (uncomp_size == 0xFFFF_FFFF || comp_size == 0xFFFF_FFFF || local_off == 0xFFFF_FFFF)
            && extra_len >= 4
        {
            parse_zip64_extra(
                source,
                extra_off,
                extra_len.min(512) as usize,
                &mut uncomp_size,
                &mut comp_size,
                &mut local_off,
            );
        }

        let Some(rec_len) = 46u64
            .checked_add(name_len)
            .and_then(|v| v.checked_add(extra_len))
            .and_then(|v| v.checked_add(comment_len))
        else {
            break;
        };
        let avail = rec_len.min(cd_end - cursor);

        children.push(StructureNode::lazy(
            ids,
            name,
            format!("method {method}, {uncomp_size} B (local @ 0x{local_off:X})"),
            cursor,
            avail,
            ColorTag::Table,
            depth,
            ExpandToken::ZipLocalEntry {
                local_header_offset: local_off,
                compressed_size: comp_size,
            },
        ));

        let Some(next) = cursor.checked_add(rec_len) else {
            break;
        };
        cursor = next;
    }

    children
}

fn parse_zip64_extra(
    source: &dyn ByteSource,
    extra_off: u64,
    extra_len: usize,
    uncomp_size: &mut u64,
    comp_size: &mut u64,
    local_off: &mut u64,
) {
    let Some(extra) = read_vec_bounded(source, extra_off, extra_len) else {
        return;
    };
    let mut pos = 0usize;
    while pos + 4 <= extra.len() {
        let id = u16::from_le_bytes([extra[pos], extra[pos + 1]]);
        let size = u16::from_le_bytes([extra[pos + 2], extra[pos + 3]]) as usize;
        pos += 4;
        if pos + size > extra.len() {
            break;
        }
        if id == 0x0001 {
            let mut field_pos = pos;
            if *uncomp_size == 0xFFFF_FFFF && field_pos + 8 <= pos + size {
                *uncomp_size =
                    u64::from_le_bytes(extra[field_pos..field_pos + 8].try_into().unwrap());
                field_pos += 8;
            }
            if *comp_size == 0xFFFF_FFFF && field_pos + 8 <= pos + size {
                *comp_size =
                    u64::from_le_bytes(extra[field_pos..field_pos + 8].try_into().unwrap());
                field_pos += 8;
            }
            if *local_off == 0xFFFF_FFFF && field_pos + 8 <= pos + size {
                *local_off =
                    u64::from_le_bytes(extra[field_pos..field_pos + 8].try_into().unwrap());
            }
            break;
        }
        pos += size;
    }
}

pub(crate) fn expand_local_entry(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    local_header_offset: u64,
    compressed_size_hint: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let Some(hdr) = read_bytes::<30>(source, local_header_offset) else {
        return Vec::new();
    };
    if hdr[..4] != LOCAL_HEADER_SIG {
        return Vec::new();
    }

    let method = read_u16_le(source, local_header_offset + 8).unwrap_or(0);
    let comp32 = read_u32_le(source, local_header_offset + 18).unwrap_or(0) as u64;
    let comp_size = if comp32 == 0xFFFF_FFFF || compressed_size_hint > comp32 {
        compressed_size_hint
    } else {
        comp32
    };
    let name_len = u16::from_le_bytes([hdr[26], hdr[27]]) as u64;
    let extra_len = u16::from_le_bytes([hdr[28], hdr[29]]) as u64;

    let mut nodes = vec![StructureNode::leaf(
        ids,
        "Local File Header",
        format!("method {method}"),
        local_header_offset,
        30,
        ColorTag::Header,
        depth,
    )];

    let name_off = local_header_offset.saturating_add(30);
    if name_len > 0 && name_off < file_len {
        let avail_name = name_len.min(file_len - name_off);
        let name = read_vec_bounded(source, name_off, avail_name.min(512) as usize)
            .map(|v| String::from_utf8_lossy(&v).into_owned())
            .unwrap_or_default();
        nodes.push(StructureNode::leaf(
            ids,
            "File Name",
            name,
            name_off,
            avail_name,
            ColorTag::Metadata,
            depth,
        ));
    }

    let extra_off = name_off.saturating_add(name_len);
    if extra_len > 0 && extra_off < file_len {
        let avail_extra = extra_len.min(file_len - extra_off);
        nodes.push(StructureNode::leaf(
            ids,
            "Extra Field",
            format!("{avail_extra} bytes"),
            extra_off,
            avail_extra,
            ColorTag::Metadata,
            depth,
        ));
    }

    let data_off = extra_off.saturating_add(extra_len);
    if comp_size > 0 && data_off < file_len {
        let avail_data = comp_size.min(file_len - data_off);
        nodes.push(StructureNode::leaf(
            ids,
            "Compressed Data",
            format!("{avail_data} bytes"),
            data_off,
            avail_data,
            ColorTag::Payload,
            depth,
        ));
    }

    // Keep unused import lint quiet if read_u64_le isn't needed directly
    let _ = read_u64_le;
    nodes
}
