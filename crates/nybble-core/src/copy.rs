use std::fmt::Write;
use std::io::Write as IoWrite;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::ByteSource;
use crate::error::CoreError;
use crate::search::parse_hex_pattern;
use crate::transform::MAX_TRANSFORM_BYTES;

/// Formatting options for `xxd`-style plain-text and Markdown hex dumps.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HexDumpOptions {
    /// Bytes displayed per row (typically `8`, `16`, or `32`).
    pub bytes_per_row: usize,
    /// Bytes grouped together without spaces (`1`, `2`, `4`, or `8`).
    pub group_size: usize,
    /// Displayed address corresponding to byte index `0`.
    pub base_address: u64,
    /// Render hex digits in lowercase (`a-f`) when `true`.
    pub lowercase_hex: bool,
    /// Emit a GitHub-flavored Markdown table instead of `xxd`-style plain text.
    pub markdown: bool,
}

impl Default for HexDumpOptions {
    fn default() -> Self {
        Self {
            bytes_per_row: 16,
            group_size: 1,
            base_address: 0,
            lowercase_hex: false,
            markdown: false,
        }
    }
}

/// Output formats supported when copying selected bytes to the clipboard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopyFormat {
    /// Continuous uppercase hex without separators (`89504E47`).
    RawHex,
    /// Space-separated uppercase hex (`89 50 4E 47`).
    SpacedHex,
    /// C array literal (`{ 0x89, 0x50, 0x4E, 0x47 }`).
    CArray,
    /// Rust slice literal (`[0x89, 0x50, 0x4E, 0x47]`).
    RustArray,
    /// Printable ASCII representation (non-printable bytes rendered as `.`).
    AsciiText,
    /// Python bytes literal (`b"\x89\x50\x4e\x47"`).
    PythonBytes,
    /// Go byte slice literal (`[]byte{0x89, 0x50, 0x4E, 0x47}`).
    GoSlice,
    /// Standard RFC 4648 Base64 encoding.
    Base64,
    /// Intel HEX records starting at the copied selection's base address.
    IntelHex,
    /// Motorola S-Record (`S1`/`S2`/`S3`) starting at the copied selection's base address.
    SRecord,
    /// Classic `xxd`-style formatted hex + ASCII dump with address gutter.
    HexDump,
    /// GitHub-flavored Markdown table (`| Offset | Hex | ASCII |`).
    MarkdownTable,
}

/// Formats `bytes` according to `format` (using base offset `0`).
pub fn format_bytes(bytes: &[u8], format: CopyFormat) -> String {
    format_bytes_at(bytes, format, 0)
}

/// Formats `bytes` according to `format`, using `base_offset` for addressed formats
/// such as [`CopyFormat::IntelHex`] and [`CopyFormat::SRecord`]. Those formats return a
/// single `ERROR: ...` line instead of records when the data would extend past 4 GiB.
pub fn format_bytes_at(bytes: &[u8], format: CopyFormat, base_offset: u64) -> String {
    if bytes.is_empty() {
        return match format {
            CopyFormat::CArray => "{ }".to_owned(),
            CopyFormat::RustArray => "[]".to_owned(),
            CopyFormat::PythonBytes => "b\"\"".to_owned(),
            CopyFormat::GoSlice => "[]byte{}".to_owned(),
            CopyFormat::IntelHex => ":00000001FF".to_owned(),
            CopyFormat::SRecord => "S9030000FC".to_owned(),
            CopyFormat::RawHex
            | CopyFormat::SpacedHex
            | CopyFormat::AsciiText
            | CopyFormat::Base64
            | CopyFormat::HexDump
            | CopyFormat::MarkdownTable => String::new(),
        };
    }

    match format {
        CopyFormat::RawHex => {
            let mut out = String::with_capacity(bytes.len() * 2);
            for &b in bytes {
                let _ = write!(out, "{b:02X}");
            }
            out
        }
        CopyFormat::SpacedHex => {
            let mut out = String::with_capacity(bytes.len() * 3);
            for (i, &b) in bytes.iter().enumerate() {
                if i > 0 {
                    out.push(' ');
                }
                let _ = write!(out, "{b:02X}");
            }
            out
        }
        CopyFormat::CArray => {
            let mut out = String::with_capacity(4 + bytes.len() * 6);
            out.push_str("{ ");
            for (i, &b) in bytes.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "0x{b:02X}");
            }
            out.push_str(" }");
            out
        }
        CopyFormat::RustArray => {
            let mut out = String::with_capacity(2 + bytes.len() * 6);
            out.push('[');
            for (i, &b) in bytes.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "0x{b:02X}");
            }
            out.push(']');
            out
        }
        CopyFormat::AsciiText => bytes
            .iter()
            .map(|&b| {
                if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect(),
        CopyFormat::PythonBytes => {
            let mut out = String::with_capacity(3 + bytes.len() * 4);
            out.push_str("b\"");
            for &b in bytes {
                let _ = write!(out, "\\x{b:02x}");
            }
            out.push('"');
            out
        }
        CopyFormat::GoSlice => {
            let mut out = String::with_capacity(8 + bytes.len() * 6);
            out.push_str("[]byte{");
            for (i, &b) in bytes.iter().enumerate() {
                if i > 0 {
                    out.push_str(", ");
                }
                let _ = write!(out, "0x{b:02X}");
            }
            out.push('}');
            out
        }
        CopyFormat::Base64 => encode_base64(bytes),
        CopyFormat::IntelHex => encode_intel_hex(bytes, base_offset),
        CopyFormat::SRecord => encode_srecord(bytes, base_offset),
        CopyFormat::HexDump => format_hex_dump(
            bytes,
            HexDumpOptions {
                base_address: base_offset,
                ..Default::default()
            },
        ),
        CopyFormat::MarkdownTable => format_hex_dump(
            bytes,
            HexDumpOptions {
                base_address: base_offset,
                markdown: true,
                ..Default::default()
            },
        ),
    }
}

/// Formats an in-memory slice as an `xxd`-style plain-text dump or Markdown table.
pub fn format_hex_dump(bytes: &[u8], opts: HexDumpOptions) -> String {
    if bytes.is_empty() {
        return String::new();
    }
    let mut out = Vec::with_capacity(bytes.len().saturating_mul(5));
    let _ = write_hex_dump_rows(bytes, opts, 0, bytes.len() as u64, &mut out);
    String::from_utf8(out).expect("hex dump output is always ASCII/UTF-8")
}

/// Streams a formatted `xxd`-style plain-text dump or Markdown table for `source[start..start+len]`.
pub fn write_hex_dump(
    source: &dyn ByteSource,
    start: u64,
    len: u64,
    opts: HexDumpOptions,
    out: &mut (impl IoWrite + ?Sized),
) -> Result<(), CoreError> {
    let cancel = AtomicBool::new(false);
    write_hex_dump_cancellable(source, start, len, opts, out, &cancel, |_, _| {})
}

/// Streams a formatted `xxd`-style plain-text dump or Markdown table with cancellation
/// and byte-progress reporting.
pub fn write_hex_dump_cancellable(
    source: &dyn ByteSource,
    start: u64,
    len: u64,
    opts: HexDumpOptions,
    out: &mut (impl IoWrite + ?Sized),
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<(), CoreError> {
    let total = source.len();
    if start >= total || len == 0 {
        return Ok(());
    }
    let count = len.min(total - start);
    if opts.markdown {
        writeln!(out, "| Offset | Hex | ASCII |")?;
        writeln!(out, "| --- | --- | --- |")?;
    }

    let bpr = opts.bytes_per_row.clamp(1, 64);
    let max_addr = opts.base_address.checked_add(count.saturating_sub(1));
    let addr_digits = if max_addr.is_none_or(|m| m > u64::from(u32::MAX)) {
        16
    } else {
        8
    };
    let rows_per_chunk = (64 * 1024 / bpr).max(1);
    let chunk_bytes = rows_per_chunk * bpr;
    let mut buf = vec![0u8; chunk_bytes];
    let mut processed = 0u64;

    while processed < count {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let to_read = (count - processed).min(chunk_bytes as u64) as usize;
        let mut filled = 0usize;
        while filled < to_read {
            let n =
                source.read_chunk(start + processed + filled as u64, &mut buf[filled..to_read])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        for (row_idx, row_bytes) in buf[..filled].chunks(bpr).enumerate() {
            let row_addr = opts
                .base_address
                .wrapping_add(processed + (row_idx * bpr) as u64);
            write_single_hex_dump_row(out, row_addr, addr_digits, row_bytes, opts)?;
        }
        processed += filled as u64;
        on_progress(processed, count);
    }
    Ok(())
}

fn write_hex_dump_rows(
    bytes: &[u8],
    opts: HexDumpOptions,
    rel_offset: u64,
    total_len: u64,
    out: &mut (impl IoWrite + ?Sized),
) -> Result<(), CoreError> {
    if opts.markdown && rel_offset == 0 {
        writeln!(out, "| Offset | Hex | ASCII |")?;
        writeln!(out, "| --- | --- | --- |")?;
    }
    let bpr = opts.bytes_per_row.clamp(1, 64);
    let max_addr = opts.base_address.checked_add(total_len.saturating_sub(1));
    let addr_digits = if max_addr.is_none_or(|m| m > u64::from(u32::MAX)) {
        16
    } else {
        8
    };
    for (row_idx, row_bytes) in bytes.chunks(bpr).enumerate() {
        let row_addr = opts
            .base_address
            .wrapping_add(rel_offset + (row_idx * bpr) as u64);
        write_single_hex_dump_row(out, row_addr, addr_digits, row_bytes, opts)?;
    }
    Ok(())
}

fn write_single_hex_dump_row(
    out: &mut (impl IoWrite + ?Sized),
    row_addr: u64,
    addr_digits: usize,
    row_bytes: &[u8],
    opts: HexDumpOptions,
) -> std::io::Result<()> {
    let bpr = opts.bytes_per_row.clamp(1, 64);
    let group = opts.group_size.clamp(1, bpr);
    let half = bpr / 2;
    let mid_gap = !opts.markdown
        && bpr >= 16
        && bpr.is_multiple_of(2)
        && group <= 2
        && half.is_multiple_of(group);

    if opts.markdown {
        if opts.lowercase_hex {
            write!(out, "| `{row_addr:0addr_digits$x}` | `")?;
        } else {
            write!(out, "| `{row_addr:0addr_digits$X}` | `")?;
        }
        for (i, &b) in row_bytes.iter().enumerate() {
            if i > 0 && i % group == 0 {
                out.write_all(b" ")?;
            }
            if opts.lowercase_hex {
                write!(out, "{b:02x}")?;
            } else {
                write!(out, "{b:02X}")?;
            }
        }
        out.write_all(b"` | ")?;

        let mut ascii = String::with_capacity(row_bytes.len() + 4);
        for &b in row_bytes {
            let ch = if (0x20..=0x7E).contains(&b) { b } else { b'.' };
            if ch == b'|' {
                ascii.push_str("\\|");
            } else {
                ascii.push(ch as char);
            }
        }
        let max_tick_run = longest_backtick_run(&ascii);
        let fence = "`".repeat(max_tick_run + 1);
        let needs_pad = ascii.starts_with('`')
            || ascii.ends_with('`')
            || ascii.starts_with(' ')
            || ascii.ends_with(' ');
        if needs_pad {
            writeln!(out, "{fence} {ascii} {fence} |")
        } else {
            writeln!(out, "{fence}{ascii}{fence} |")
        }
    } else {
        if opts.lowercase_hex {
            write!(out, "{row_addr:0addr_digits$x}: ")?;
        } else {
            write!(out, "{row_addr:0addr_digits$X}: ")?;
        }
        for i in 0..bpr {
            if i > 0 {
                if mid_gap && i == half {
                    out.write_all(b" ")?;
                }
                if i % group == 0 {
                    out.write_all(b" ")?;
                }
            }
            if let Some(&b) = row_bytes.get(i) {
                if opts.lowercase_hex {
                    write!(out, "{b:02x}")?;
                } else {
                    write!(out, "{b:02X}")?;
                }
            } else {
                out.write_all(b"  ")?;
            }
        }
        out.write_all(b"  |")?;
        for &b in row_bytes {
            let ch = if (0x20..=0x7E).contains(&b) { b } else { b'.' };
            out.write_all(&[ch])?;
        }
        writeln!(out, "|")
    }
}

fn longest_backtick_run(s: &str) -> usize {
    let mut best = 0usize;
    let mut cur = 0usize;
    for b in s.bytes() {
        if b == b'`' {
            cur += 1;
            if cur > best {
                best = cur;
            }
        } else {
            cur = 0;
        }
    }
    best
}

fn encode_base64(bytes: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let b0 = chunk[0] as usize;
        let b1 = chunk.get(1).copied().unwrap_or(0) as usize;
        let b2 = chunk.get(2).copied().unwrap_or(0) as usize;
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[(triple >> 18) & 0x3F] as char);
        out.push(TABLE[(triple >> 12) & 0x3F] as char);
        if chunk.len() > 1 {
            out.push(TABLE[(triple >> 6) & 0x3F] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[triple & 0x3F] as char);
        } else {
            out.push('=');
        }
    }
    out
}

/// Decodes standard RFC 4648 Base64 text (ignoring ASCII whitespace).
pub fn decode_base64(input: &str) -> Result<Vec<u8>, CoreError> {
    let cleaned: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if cleaned.is_empty() {
        return Err(CoreError::InvalidHexPattern(
            "Base64 input must not be empty".to_owned(),
        ));
    }
    if !cleaned.len().is_multiple_of(4) {
        return Err(CoreError::InvalidHexPattern(
            "Base64 length must be a multiple of 4".to_owned(),
        ));
    }
    let val_of = |b: u8| -> Option<u8> {
        match b {
            b'A'..=b'Z' => Some(b - b'A'),
            b'a'..=b'z' => Some(b - b'a' + 26),
            b'0'..=b'9' => Some(b - b'0' + 52),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    };

    let mut out = Vec::with_capacity((cleaned.len() / 4) * 3);
    let num_quads = cleaned.len() / 4;
    for (qi, quad) in cleaned.as_chunks::<4>().0.iter().enumerate() {
        let is_last = qi + 1 == num_quads;
        let a = val_of(quad[0])
            .ok_or_else(|| CoreError::InvalidHexPattern("invalid Base64 character".to_owned()))?;
        let b = val_of(quad[1])
            .ok_or_else(|| CoreError::InvalidHexPattern("invalid Base64 character".to_owned()))?;
        match (quad[2], quad[3]) {
            (b'=', b'=') if is_last => {
                if (b & 0x0F) != 0 {
                    return Err(CoreError::InvalidHexPattern(
                        "non-canonical Base64 trailing pad bits".to_owned(),
                    ));
                }
                out.push((a << 2) | (b >> 4));
            }
            (c_ch, b'=') if is_last => {
                let c = val_of(c_ch).ok_or_else(|| {
                    CoreError::InvalidHexPattern("invalid Base64 character".to_owned())
                })?;
                if (c & 0x03) != 0 {
                    return Err(CoreError::InvalidHexPattern(
                        "non-canonical Base64 trailing pad bits".to_owned(),
                    ));
                }
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
            }
            (b'=', _) | (_, b'=') => {
                return Err(CoreError::InvalidHexPattern(
                    "invalid Base64 padding position".to_owned(),
                ));
            }
            (c_ch, d_ch) => {
                let c = val_of(c_ch).ok_or_else(|| {
                    CoreError::InvalidHexPattern("invalid Base64 character".to_owned())
                })?;
                let d = val_of(d_ch).ok_or_else(|| {
                    CoreError::InvalidHexPattern("invalid Base64 character".to_owned())
                })?;
                out.push((a << 2) | (b >> 4));
                out.push((b << 4) | (c >> 2));
                out.push((c << 6) | d);
            }
        }
    }
    Ok(out)
}

fn encode_intel_hex(bytes: &[u8], base_offset: u64) -> String {
    let mut out = String::new();
    let mut current_upper: Option<u16> = None;
    let fits_u32 = base_offset <= u64::from(u32::MAX)
        && (bytes.len() as u64) <= (u64::from(u32::MAX) - base_offset).saturating_add(1);
    if !fits_u32 {
        return address_overflow_warning("Intel HEX", bytes.len(), base_offset);
    }
    let mut addr = base_offset;

    for chunk in bytes.chunks(16) {
        let addr32 = (addr & 0xFFFF_FFFF) as u32;
        let upper = (addr32 >> 16) as u16;
        if current_upper != Some(upper) {
            if upper != 0 || current_upper.is_some() {
                let up_bytes = upper.to_be_bytes();
                let sum = 2u8
                    .wrapping_add(0x04)
                    .wrapping_add(up_bytes[0])
                    .wrapping_add(up_bytes[1]);
                let csum = (!sum).wrapping_add(1);
                let _ = writeln!(out, ":02000004{upper:04X}{csum:02X}");
            }
            current_upper = Some(upper);
        }

        // Split across 64 KiB boundary if a single 16-byte chunk crosses it
        let low16 = (addr32 & 0xFFFF) as usize;
        let max_in_bank = (0x1_0000 - low16).min(chunk.len());
        write_ihex_data_line(&mut out, low16 as u16, &chunk[..max_in_bank]);
        if max_in_bank < chunk.len() {
            let next_addr32 = addr32.wrapping_add(max_in_bank as u32);
            let next_upper = (next_addr32 >> 16) as u16;
            let up_bytes = next_upper.to_be_bytes();
            let sum = 2u8
                .wrapping_add(0x04)
                .wrapping_add(up_bytes[0])
                .wrapping_add(up_bytes[1]);
            let csum = (!sum).wrapping_add(1);
            let _ = writeln!(out, ":02000004{next_upper:04X}{csum:02X}");
            current_upper = Some(next_upper);
            write_ihex_data_line(
                &mut out,
                (next_addr32 & 0xFFFF) as u16,
                &chunk[max_in_bank..],
            );
        }
        addr = addr.wrapping_add(chunk.len() as u64);
    }
    out.push_str(":00000001FF");
    out
}

/// Returned instead of records when the data does not fit in the 32-bit address space of
/// Intel HEX or S-Record; relocating it would misplace it without any notice.
fn address_overflow_warning(format_name: &str, len: usize, base_offset: u64) -> String {
    format!(
        "ERROR: {format_name} addresses are limited to 32 bits; \
         cannot encode {len} byte(s) starting at 0x{base_offset:X}"
    )
}

fn write_ihex_data_line(out: &mut String, low16: u16, data: &[u8]) {
    let len = data.len() as u8;
    let a_bytes = low16.to_be_bytes();
    let mut sum = len.wrapping_add(a_bytes[0]).wrapping_add(a_bytes[1]);
    let _ = write!(out, ":{len:02X}{low16:04X}00");
    for &b in data {
        sum = sum.wrapping_add(b);
        let _ = write!(out, "{b:02X}");
    }
    let csum = (!sum).wrapping_add(1);
    let _ = writeln!(out, "{csum:02X}");
}

/// Parses Intel HEX records into a contiguous byte buffer bounded by [`MAX_TRANSFORM_BYTES`].
pub fn parse_intel_hex(input: &str) -> Result<Vec<u8>, CoreError> {
    let mut upper_addr: u64 = 0;
    let mut seg_base: u64 = 0;
    let mut min_addr: Option<u64> = None;
    let mut max_end: u64 = 0;
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut saw_eof = false;

    for (line_no, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let hex_body = line.strip_prefix(':').ok_or_else(|| {
            CoreError::InvalidHexPattern(format!("Intel HEX line {} missing ':'", line_no + 1))
        })?;
        let record = decode_exact_hex_bytes(hex_body)?;
        if record.len() < 5 {
            return Err(CoreError::InvalidHexPattern(format!(
                "Intel HEX line {} too short",
                line_no + 1
            )));
        }
        let byte_count = record[0] as usize;
        if record.len() != 5 + byte_count {
            return Err(CoreError::InvalidHexPattern(format!(
                "Intel HEX line {} byte count mismatch",
                line_no + 1
            )));
        }
        let sum = record.iter().copied().fold(0u8, u8::wrapping_add);
        if sum != 0 {
            return Err(CoreError::InvalidHexPattern(format!(
                "Intel HEX line {} checksum mismatch",
                line_no + 1
            )));
        }
        let addr16 = u16::from_be_bytes([record[1], record[2]]) as u64;
        let rec_type = record[3];
        let payload = &record[4..4 + byte_count];

        match rec_type {
            0x00 => {
                if payload.is_empty() {
                    continue;
                }
                let abs = upper_addr.saturating_add(seg_base.saturating_add(addr16));
                let end = abs.saturating_add(payload.len() as u64);
                let next_min = min_addr.map_or(abs, |m| m.min(abs));
                let next_max = max_end.max(end);
                if next_max.saturating_sub(next_min) > MAX_TRANSFORM_BYTES {
                    return Err(CoreError::TransformError(format!(
                        "Intel HEX span exceeds {MAX_TRANSFORM_BYTES} byte limit"
                    )));
                }
                min_addr = Some(next_min);
                max_end = next_max;
                chunks.push((abs, payload.to_vec()));
            }
            0x01 => {
                if !payload.is_empty() {
                    return Err(CoreError::InvalidHexPattern(
                        "Intel HEX type 01 EOF record must have 0 data bytes".to_owned(),
                    ));
                }
                saw_eof = true;
                break;
            }
            0x02 => {
                if payload.len() != 2 {
                    return Err(CoreError::InvalidHexPattern(
                        "Intel HEX type 02 requires 2 data bytes".to_owned(),
                    ));
                }
                seg_base = u64::from(u16::from_be_bytes([payload[0], payload[1]])) << 4;
                upper_addr = 0;
            }
            0x04 => {
                if payload.len() != 2 {
                    return Err(CoreError::InvalidHexPattern(
                        "Intel HEX type 04 requires 2 data bytes".to_owned(),
                    ));
                }
                upper_addr = u64::from(u16::from_be_bytes([payload[0], payload[1]])) << 16;
                seg_base = 0;
            }
            0x03 | 0x05 => {
                if payload.len() != 4 {
                    return Err(CoreError::InvalidHexPattern(format!(
                        "Intel HEX type {rec_type:02X} requires 4 data bytes"
                    )));
                }
            }
            other => {
                return Err(CoreError::InvalidHexPattern(format!(
                    "unsupported Intel HEX record type 0x{other:02X}"
                )));
            }
        }
    }

    if chunks.is_empty() {
        if saw_eof {
            return Ok(Vec::new());
        }
        return Err(CoreError::InvalidHexPattern(
            "Intel HEX contained no data records".to_owned(),
        ));
    }
    let start = min_addr.unwrap_or(0);
    let span = (max_end - start) as usize;
    let mut out = vec![0u8; span];
    for (abs, data) in chunks {
        let rel = (abs - start) as usize;
        out[rel..rel + data.len()].copy_from_slice(&data);
    }
    Ok(out)
}

fn encode_srecord(bytes: &[u8], base_offset: u64) -> String {
    let fits_u32 = base_offset <= u64::from(u32::MAX)
        && (bytes.len() as u64) <= (u64::from(u32::MAX) - base_offset).saturating_add(1);
    if !fits_u32 {
        return address_overflow_warning("S-Record", bytes.len(), base_offset);
    }
    let max_addr = base_offset.saturating_add(bytes.len().saturating_sub(1) as u64);
    let (data_type, term_type, addr_len): (char, char, usize) = if max_addr <= 0xFFFF {
        ('1', '9', 2)
    } else if max_addr <= 0x00FF_FFFF {
        ('2', '8', 3)
    } else {
        ('3', '7', 4)
    };

    let mut out = String::new();
    let mut addr = base_offset;
    for chunk in bytes.chunks(16) {
        let count = (addr_len + chunk.len() + 1) as u8;
        let addr_bytes = ((addr & 0xFFFF_FFFF) as u32).to_be_bytes();
        let addr_slice = &addr_bytes[4 - addr_len..];
        let mut sum = count;
        let _ = write!(out, "S{data_type}{count:02X}");
        for &ab in addr_slice {
            sum = sum.wrapping_add(ab);
            let _ = write!(out, "{ab:02X}");
        }
        for &b in chunk {
            sum = sum.wrapping_add(b);
            let _ = write!(out, "{b:02X}");
        }
        let csum = !sum;
        let _ = writeln!(out, "{csum:02X}");
        addr = addr.wrapping_add(chunk.len() as u64);
    }

    let term_count = (addr_len + 1) as u8;
    let term_csum = !term_count;
    let _ = write!(out, "S{term_type}{term_count:02X}");
    for _ in 0..addr_len {
        out.push_str("00");
    }
    let _ = write!(out, "{term_csum:02X}");
    out
}

/// Parses Motorola S-Record (`S1`/`S2`/`S3`) text into a contiguous byte buffer bounded by [`MAX_TRANSFORM_BYTES`].
pub fn parse_srecord(input: &str) -> Result<Vec<u8>, CoreError> {
    let mut min_addr: Option<u64> = None;
    let mut max_end: u64 = 0;
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut saw_term = false;

    for (line_no, raw_line) in input.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }
        let mut chars = line.chars();
        if chars.next() != Some('S') {
            return Err(CoreError::InvalidHexPattern(format!(
                "S-Record line {} must start with 'S'",
                line_no + 1
            )));
        }
        let rec_type = chars.next().ok_or_else(|| {
            CoreError::InvalidHexPattern(format!("S-Record line {} missing type", line_no + 1))
        })?;
        let raw = decode_exact_hex_bytes(chars.as_str())?;
        if raw.len() < 2 {
            return Err(CoreError::InvalidHexPattern(format!(
                "S-Record line {} too short",
                line_no + 1
            )));
        }
        let count = raw[0] as usize;
        if count + 1 != raw.len() {
            return Err(CoreError::InvalidHexPattern(format!(
                "S-Record line {} byte count mismatch",
                line_no + 1
            )));
        }
        let sum = raw[..raw.len() - 1]
            .iter()
            .copied()
            .fold(0u8, u8::wrapping_add);
        if (!sum) != raw[raw.len() - 1] {
            return Err(CoreError::InvalidHexPattern(format!(
                "S-Record line {} checksum mismatch",
                line_no + 1
            )));
        }

        let addr_len = match rec_type {
            '0' => {
                if count < 3 {
                    return Err(CoreError::InvalidHexPattern(format!(
                        "S-Record line {} invalid S0 byte count",
                        line_no + 1
                    )));
                }
                continue;
            }
            '5' => {
                if count != 3 {
                    return Err(CoreError::InvalidHexPattern(format!(
                        "S-Record line {} S5 requires byte count 3",
                        line_no + 1
                    )));
                }
                continue;
            }
            '6' => {
                if count != 4 {
                    return Err(CoreError::InvalidHexPattern(format!(
                        "S-Record line {} S6 requires byte count 4",
                        line_no + 1
                    )));
                }
                continue;
            }
            '9' => {
                if count != 3 {
                    return Err(CoreError::InvalidHexPattern(format!(
                        "S-Record line {} S9 requires byte count 3",
                        line_no + 1
                    )));
                }
                saw_term = true;
                break;
            }
            '8' => {
                if count != 4 {
                    return Err(CoreError::InvalidHexPattern(format!(
                        "S-Record line {} S8 requires byte count 4",
                        line_no + 1
                    )));
                }
                saw_term = true;
                break;
            }
            '7' => {
                if count != 5 {
                    return Err(CoreError::InvalidHexPattern(format!(
                        "S-Record line {} S7 requires byte count 5",
                        line_no + 1
                    )));
                }
                saw_term = true;
                break;
            }
            '1' => 2usize,
            '2' => 3usize,
            '3' => 4usize,
            _ => {
                return Err(CoreError::InvalidHexPattern(format!(
                    "unsupported S-Record type S{rec_type}"
                )));
            }
        };
        if raw.len() < 1 + addr_len + 1 {
            return Err(CoreError::InvalidHexPattern(format!(
                "S-Record line {} truncated address",
                line_no + 1
            )));
        }
        let mut addr = 0u64;
        for &ab in &raw[1..1 + addr_len] {
            addr = (addr << 8) | u64::from(ab);
        }
        let payload = &raw[1 + addr_len..raw.len() - 1];
        if payload.is_empty() {
            continue;
        }
        let end = addr.saturating_add(payload.len() as u64);
        let next_min = min_addr.map_or(addr, |m| m.min(addr));
        let next_max = max_end.max(end);
        if next_max.saturating_sub(next_min) > MAX_TRANSFORM_BYTES {
            return Err(CoreError::TransformError(format!(
                "S-Record span exceeds {MAX_TRANSFORM_BYTES} byte limit"
            )));
        }
        min_addr = Some(next_min);
        max_end = next_max;
        chunks.push((addr, payload.to_vec()));
    }

    if chunks.is_empty() {
        if saw_term {
            return Ok(Vec::new());
        }
        return Err(CoreError::InvalidHexPattern(
            "S-Record contained no data records".to_owned(),
        ));
    }
    let start = min_addr.unwrap_or(0);
    let span = (max_end - start) as usize;
    let mut out = vec![0u8; span];
    for (abs, data) in chunks {
        let rel = (abs - start) as usize;
        out[rel..rel + data.len()].copy_from_slice(&data);
    }
    Ok(out)
}

fn decode_exact_hex_bytes(hex: &str) -> Result<Vec<u8>, CoreError> {
    if !hex.len().is_multiple_of(2) || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(CoreError::InvalidHexPattern(format!(
            "invalid hex record body '{hex}'"
        )));
    }
    let mut out = Vec::with_capacity(hex.len() / 2);
    for pair in hex.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).unwrap_or("00");
        let b = u8::from_str_radix(s, 16)
            .map_err(|_| CoreError::InvalidHexPattern("invalid hex byte".to_owned()))?;
        out.push(b);
    }
    Ok(out)
}

fn parse_python_bytes(raw: &str) -> Result<Vec<u8>, CoreError> {
    let trimmed = raw.trim();
    let body = if trimmed.starts_with("b\"") || trimmed.starts_with("B\"") {
        trimmed
            .get(2..)
            .and_then(|s| s.strip_suffix('"'))
            .ok_or_else(|| {
                CoreError::InvalidHexPattern("unclosed Python bytes literal".to_owned())
            })?
    } else if trimmed.starts_with("b'") || trimmed.starts_with("B'") {
        trimmed
            .get(2..)
            .and_then(|s| s.strip_suffix('\''))
            .ok_or_else(|| {
                CoreError::InvalidHexPattern("unclosed Python bytes literal".to_owned())
            })?
    } else if (trimmed.starts_with('"') || trimmed.starts_with('\'')) && trimmed.contains("\\x") {
        let quote = trimmed.as_bytes()[0] as char;
        trimmed
            .get(1..)
            .and_then(|s| s.strip_suffix(quote))
            .ok_or_else(|| {
                CoreError::InvalidHexPattern("unclosed quoted string literal".to_owned())
            })?
    } else if trimmed.contains("\\x") {
        trimmed
    } else {
        return Err(CoreError::InvalidHexPattern(
            "not a Python bytes literal".to_owned(),
        ));
    };

    let mut out = Vec::with_capacity(body.len());
    let bytes = body.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            if i >= bytes.len() {
                return Err(CoreError::InvalidHexPattern(
                    "trailing backslash in Python bytes literal".to_owned(),
                ));
            }
            match bytes[i] {
                b'\\' => {
                    out.push(b'\\');
                    i += 1;
                }
                b'\'' => {
                    out.push(b'\'');
                    i += 1;
                }
                b'"' => {
                    out.push(b'"');
                    i += 1;
                }
                b'n' => {
                    out.push(b'\n');
                    i += 1;
                }
                b'r' => {
                    out.push(b'\r');
                    i += 1;
                }
                b't' => {
                    out.push(b'\t');
                    i += 1;
                }
                b'0' => {
                    out.push(0);
                    i += 1;
                }
                b'x' | b'X' => {
                    if i + 2 >= bytes.len()
                        || !bytes[i + 1].is_ascii_hexdigit()
                        || !bytes[i + 2].is_ascii_hexdigit()
                    {
                        return Err(CoreError::InvalidHexPattern(
                            "invalid or incomplete \\xHH escape".to_owned(),
                        ));
                    }
                    let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3]).expect("ASCII hex");
                    let v = u8::from_str_radix(hex_str, 16).expect("ASCII hex");
                    out.push(v);
                    i += 3;
                }
                other => {
                    out.push(b'\\');
                    out.push(other);
                    i += 1;
                }
            }
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    Ok(out)
}

/// Auto-detects clipboard text in Intel HEX, Motorola S-Record, Python bytes, Go/C/Rust array,
/// raw/spaced hex, or Base64 formats and returns `(decoded_bytes, format_label)`.
pub fn parse_smart_paste(raw: &str) -> Result<(Vec<u8>, &'static str), CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::InvalidHexPattern(
            "clipboard text is empty".to_owned(),
        ));
    }

    let first_non_empty = trimmed.lines().map(str::trim).find(|l| !l.is_empty());
    if let Some(first) = first_non_empty {
        if first.starts_with(':') {
            return Ok((parse_intel_hex(trimmed)?, "Intel HEX"));
        }
        let looks_like_srecord = first.len() >= 10
            && first.len().is_multiple_of(2)
            && first.as_bytes()[0] == b'S'
            && first.as_bytes()[1].is_ascii_digit()
            && first[2..].bytes().all(|b| b.is_ascii_hexdigit());
        if looks_like_srecord {
            return Ok((parse_srecord(trimmed)?, "Motorola S-Record"));
        }
    }

    if trimmed.starts_with("b\"")
        || trimmed.starts_with("b'")
        || trimmed.starts_with("B\"")
        || trimmed.starts_with("B'")
        || trimmed.contains("\\x")
    {
        return Ok((parse_python_bytes(trimmed)?, "Python bytes"));
    }

    if let Some(go_body) = trimmed.strip_prefix("[]byte") {
        if let Some(inner) = go_body
            .trim()
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'))
        {
            if inner.trim().is_empty() {
                return Ok((Vec::new(), "Go slice"));
            }
            if let Ok(bytes) = parse_hex_pattern(inner) {
                return Ok((bytes, "Go slice"));
            }
        } else if let Ok(bytes) = parse_hex_pattern(go_body) {
            return Ok((bytes, "Go slice"));
        }
    }

    let is_empty_hex_array = (trimmed.starts_with('{')
        && trimmed.ends_with('}')
        && trimmed[1..trimmed.len() - 1].trim().is_empty())
        || (trimmed.starts_with('[')
            && trimmed.ends_with(']')
            && trimmed[1..trimmed.len() - 1].trim().is_empty());
    if is_empty_hex_array {
        return Ok((Vec::new(), "Hex array"));
    }

    if let Ok(bytes) = parse_hex_pattern(trimmed) {
        let label = if trimmed.starts_with('{') || trimmed.starts_with('[') {
            "Hex array"
        } else {
            "Hex"
        };
        return Ok((bytes, label));
    }

    if let Ok(bytes) = decode_base64(trimmed) {
        return Ok((bytes, "Base64"));
    }

    Err(CoreError::InvalidHexPattern(
        "unrecognized clipboard format (expected hex, array, Python bytes, Base64, Intel HEX, or S-Record)"
            .to_owned(),
    ))
}
