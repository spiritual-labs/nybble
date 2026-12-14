use nybble_core::ByteSource;

use crate::parser::{ColorTag, ExpandToken, IdGen, ParseLimits, StructureNode};
use crate::reader::read_vec_bounded;

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let file_len = source.len();
    if file_len < 8 {
        return Vec::new();
    }

    let head_len = file_len.min(1024) as usize;
    let Some(head) = read_vec_bounded(source, 0, head_len) else {
        return Vec::new();
    };
    let Some(hdr_rel) = find_bytes(&head, b"%PDF-") else {
        return Vec::new();
    };

    let line_end = head[hdr_rel..]
        .iter()
        .position(|&b| b == b'\r' || b == b'\n')
        .map(|p| hdr_rel + p)
        .unwrap_or(head.len());
    let ver_str = String::from_utf8_lossy(&head[hdr_rel..line_end]).into_owned();

    let mut nodes = vec![StructureNode::leaf(
        ids,
        "PDF Header",
        ver_str,
        hdr_rel as u64,
        (line_end - hdr_rel) as u64,
        ColorTag::Signature,
        0,
    )];

    let tail_len = file_len.min(limits.max_eocd_scan.max(1024)) as usize;
    let tail_start = file_len - tail_len as u64;
    let Some(tail) = read_vec_bounded(source, tail_start, tail_len) else {
        return nodes;
    };

    let eof_rel = rfind_bytes(&tail, b"%%EOF");
    let startxref_rel = rfind_bytes(&tail, b"startxref");

    if let Some(sx_rel) = startxref_rel {
        let after_kw = &tail[sx_rel + 9..];
        let mut digit_start = 0usize;
        while digit_start < after_kw.len() && after_kw[digit_start].is_ascii_whitespace() {
            digit_start += 1;
        }
        let mut digit_end = digit_start;
        while digit_end < after_kw.len() && after_kw[digit_end].is_ascii_digit() {
            digit_end += 1;
        }
        let xref_off = std::str::from_utf8(&after_kw[digit_start..digit_end])
            .ok()
            .and_then(|s| s.parse::<u64>().ok());

        if let Some(xoff) = xref_off
            && xoff < file_len
        {
            let probe = read_vec_bounded(source, xoff, 16).unwrap_or_default();
            if probe.starts_with(b"xref") {
                let trailer = find_trailer(source, xoff);
                let xref_len = trailer
                    .map(|(tr_off, _)| tr_off.saturating_sub(xoff))
                    .unwrap_or(file_len - xoff)
                    .clamp(4, 64 * 1024);
                nodes.push(StructureNode::lazy(
                    ids,
                    "Cross-Reference Table",
                    format!("xref @ 0x{xoff:X}"),
                    xoff,
                    xref_len,
                    ColorTag::Table,
                    0,
                    ExpandToken::PdfXref { offset: xoff },
                ));
                if let Some((tr_off, tr_len)) = trailer {
                    nodes.push(StructureNode::leaf(
                        ids,
                        "Trailer Dictionary",
                        format!("{tr_len} B"),
                        tr_off,
                        tr_len,
                        ColorTag::Metadata,
                        0,
                    ));
                }
            } else {
                nodes.push(StructureNode::lazy(
                    ids,
                    "Cross-Reference Stream",
                    format!("obj @ 0x{xoff:X}"),
                    xoff,
                    (file_len - xoff).min(4096),
                    ColorTag::Table,
                    0,
                    ExpandToken::PdfObject { offset: xoff },
                ));
            }
        }

        let sx_abs = tail_start + sx_rel as u64;
        let sx_len = (9 + digit_end) as u64;
        nodes.push(StructureNode::leaf(
            ids,
            "startxref Pointer",
            xref_off
                .map(|v| format!("0x{v:X} ({v})"))
                .unwrap_or_else(|| "invalid".to_owned()),
            sx_abs,
            sx_len.min(file_len - sx_abs),
            ColorTag::Footer,
            0,
        ));
    }

    if let Some(eof_r) = eof_rel {
        let eof_abs = tail_start + eof_r as u64;
        nodes.push(StructureNode::leaf(
            ids,
            "EOF Marker",
            "%%EOF",
            eof_abs,
            5u64.min(file_len - eof_abs),
            ColorTag::Footer,
            0,
        ));
    }

    nodes
}

pub(crate) fn expand_xref(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    offset: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let Some(buf) = read_vec_bounded(source, offset, 64 * 1024) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&buf);
    let mut lines = text.lines();
    let Some(first_line) = lines.next() else {
        return Vec::new();
    };
    if !first_line.trim_start().starts_with("xref") {
        return Vec::new();
    }

    let file_len = source.len();
    let mut children = Vec::new();
    let mut cur_obj_num: u64 = 0;
    let mut remaining_in_sub: u64 = 0;

    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if trimmed.starts_with("trailer") || children.len() >= limits.max_nodes_per_expand {
            break;
        }

        if remaining_in_sub == 0 {
            let mut parts = trimmed.split_whitespace();
            if let (Some(a), Some(b)) = (parts.next(), parts.next())
                && let (Ok(start_id), Ok(cnt)) = (a.parse::<u64>(), b.parse::<u64>())
            {
                cur_obj_num = start_id;
                remaining_in_sub = cnt;
            }
            continue;
        }

        let mut parts = trimmed.split_whitespace();
        if let (Some(off_s), Some(gen_s), Some(flag)) = (parts.next(), parts.next(), parts.next())
            && let (Ok(obj_off), Ok(gen_num)) = (off_s.parse::<u64>(), gen_s.parse::<u32>())
        {
            if flag == "n" && obj_off > 0 && obj_off < file_len {
                children.push(StructureNode::lazy(
                    ids,
                    format!("Object {cur_obj_num} {gen_num} R"),
                    format!("offset 0x{obj_off:X}"),
                    obj_off,
                    (file_len - obj_off).min(512),
                    ColorTag::Header,
                    depth,
                    ExpandToken::PdfObject { offset: obj_off },
                ));
            }
            cur_obj_num = cur_obj_num.saturating_add(1);
            remaining_in_sub = remaining_in_sub.saturating_sub(1);
        } else {
            remaining_in_sub = 0;
        }
    }

    children
}

pub(crate) fn expand_object(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    offset: u64,
    depth: usize,
) -> Vec<StructureNode> {
    let Some(buf) = read_vec_bounded(source, offset, 64 * 1024) else {
        return Vec::new();
    };
    let obj_end_rel = find_bytes(&buf, b"endobj")
        .map(|p| p + 6)
        .unwrap_or(buf.len());
    let slice = &buf[..obj_end_rel];

    if let Some((stream_kw, data_start)) = find_pdf_stream_keyword(slice) {
        let data_end = rfind_bytes(&slice[data_start..], b"endstream")
            .map(|r| data_start + r)
            .unwrap_or(slice.len());
        let mut nodes = vec![StructureNode::leaf(
            ids,
            "Object Dictionary",
            format!("{stream_kw} B"),
            offset,
            stream_kw as u64,
            ColorTag::Header,
            depth,
        )];
        if data_end > data_start {
            nodes.push(StructureNode::leaf(
                ids,
                "Stream Data",
                format!("{} B", data_end - data_start),
                offset + data_start as u64,
                (data_end - data_start) as u64,
                ColorTag::Payload,
                depth,
            ));
        }
        nodes
    } else {
        vec![StructureNode::leaf(
            ids,
            "Indirect Object",
            format!("{obj_end_rel} B"),
            offset,
            obj_end_rel as u64,
            ColorTag::Header,
            depth,
        )]
    }
}

fn find_pdf_stream_keyword(slice: &[u8]) -> Option<(usize, usize)> {
    for (idx, w) in slice.windows(6).enumerate() {
        if w != b"stream" {
            continue;
        }
        if idx > 0 && !is_pdf_delim_or_ws(slice[idx - 1]) {
            continue;
        }
        let after = idx + 6;
        match (slice.get(after), slice.get(after + 1)) {
            (Some(&b'\r'), Some(&b'\n')) => return Some((idx, after + 2)),
            (Some(&b'\n'), _) | (Some(&b'\r'), _) => return Some((idx, after + 1)),
            _ => continue,
        }
    }
    None
}

fn is_pdf_delim_or_ws(b: u8) -> bool {
    b == 0 || b.is_ascii_whitespace() || matches!(b, b'>' | b']' | b')' | b'/')
}

fn find_trailer(source: &dyn ByteSource, xref_off: u64) -> Option<(u64, u64)> {
    let window = read_vec_bounded(source, xref_off, 128 * 1024)?;
    let tr_rel = find_bytes(&window, b"trailer")?;
    let end_rel = find_bytes(&window[tr_rel..], b"startxref")
        .map(|p| tr_rel + p)
        .unwrap_or(window.len());
    Some((xref_off + tr_rel as u64, (end_rel - tr_rel).max(7) as u64))
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

fn rfind_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).rposition(|w| w == needle)
}
