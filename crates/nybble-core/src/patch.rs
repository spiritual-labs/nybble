use std::fmt::Write as _;
use std::fs::File;
use std::io::Read;
use std::path::Path;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::{
    ByteSource, CoreError, DiffMode, DiffOptions, DiffResult, diff_sources, parse_hex_pattern,
};

/// Maximum reconstructed output size accepted when applying a patch (256 MiB).
pub const MAX_PATCH_OUTPUT_BYTES: u64 = 256 * 1024 * 1024;

/// Maximum literal payload bytes allowed when exporting a patch (64 MiB).
pub const MAX_EXPORT_PATCH_PAYLOAD_BYTES: u64 = 64 * 1024 * 1024;

/// Maximum number of change hunks held in memory when computing a diff for patch export,
/// and accepted when parsing a Unified-Hex patch (2^20).
pub const MAX_PATCH_HUNKS: usize = 1 << 20;

const STREAM_CHUNK_BYTES: usize = 256 * 1024;
const UNIFIED_HEX_MAX_DIFF_BYTES: u64 = 16 * 1024 * 1024;

/// Supported binary/text patch formats for export and import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PatchFormat {
    /// International Patching System (`PATCH` ... `EOF`, 24-bit offsets).
    Ips,
    /// Beat Patching System (`BPS1` VLQ + CRC32 + copy/insert opcodes).
    Bps,
    /// Human-readable hex hunk diff/patch format.
    UnifiedHex,
}

impl PatchFormat {
    /// Default file extension without leading dot.
    pub fn extension(self) -> &'static str {
        match self {
            Self::Ips => "ips",
            Self::Bps => "bps",
            Self::UnifiedHex => "hexpatch",
        }
    }

    /// Short display label.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Ips => "IPS",
            Self::Bps => "BPS",
            Self::UnifiedHex => "Unified Hex",
        }
    }

    /// Plain-English label suitable for dialogs and documentation.
    pub fn friendly_name(self) -> &'static str {
        match self {
            Self::Bps => "BPS — Verified Binary Patch (Recommended)",
            Self::Ips => "IPS — Legacy Binary Patch (<=16 MiB)",
            Self::UnifiedHex => "Unified Hex — Readable Text Patch",
        }
    }

    /// Concise, approachable button label for compact toolbars.
    pub fn button_label(self) -> &'static str {
        match self {
            Self::Bps => "BPS (Verified)",
            Self::Ips => "IPS (Legacy <=16M)",
            Self::UnifiedHex => "Hex Text",
        }
    }

    /// Plain-English explanation of capabilities and trade-offs for tooltips/docs.
    pub fn description(self) -> &'static str {
        match self {
            Self::Bps => {
                "Recommended binary patch (.bps): saves overwrites, inserts, and deletes for files of any size, with CRC32 verification to prevent patching the wrong file."
            }
            Self::Ips => {
                "Legacy binary patch (.ips): simple fixed-offset overwrite format for older ROM/firmware tools (max 16 MiB, no checksum verification or shifted inserts)."
            }
            Self::UnifiedHex => {
                "Human-readable text patch (.hexpatch): lists the original and new hex bytes of each changed range, for review or sharing."
            }
        }
    }

    /// Infers patch format from a file extension, if recognized.
    pub fn from_path(path: &Path) -> Option<Self> {
        let ext = path.extension()?.to_str()?;
        if ext.eq_ignore_ascii_case("ips") {
            Some(Self::Ips)
        } else if ext.eq_ignore_ascii_case("bps") {
            Some(Self::Bps)
        } else if ext.eq_ignore_ascii_case("hexpatch")
            || ext.eq_ignore_ascii_case("patch")
            || ext.eq_ignore_ascii_case("diff")
        {
            Some(Self::UnifiedHex)
        } else {
            None
        }
    }

    /// Detects patch format from file contents.
    pub fn detect(bytes: &[u8]) -> Option<Self> {
        if bytes.starts_with(b"PATCH") {
            Some(Self::Ips)
        } else if bytes.starts_with(b"BPS1") {
            Some(Self::Bps)
        } else if let Ok(text) = std::str::from_utf8(bytes)
            && (text.contains("@@ -0x")
                || text.contains("@@ -0X")
                || text.contains("# Nybble Unified-Hex Patch")
                || text.contains("--- source"))
        {
            Some(Self::UnifiedHex)
        } else {
            None
        }
    }
}

fn crc32_table() -> &'static [u32; 256] {
    static TABLE: OnceLock<[u32; 256]> = OnceLock::new();
    TABLE.get_or_init(|| {
        let mut t = [0u32; 256];
        for (i, entry) in t.iter_mut().enumerate() {
            let mut crc = i as u32;
            for _ in 0..8 {
                if (crc & 1) != 0 {
                    crc = (crc >> 1) ^ 0xEDB8_8320;
                } else {
                    crc >>= 1;
                }
            }
            *entry = crc;
        }
        t
    })
}

pub(crate) fn crc32_update(mut crc: u32, data: &[u8]) -> u32 {
    let table = crc32_table();
    crc = !crc;
    for &b in data {
        let idx = ((crc ^ (b as u32)) & 0xFF) as usize;
        crc = (crc >> 8) ^ table[idx];
    }
    !crc
}

/// Computes IEEE 802.3 CRC32 over an in-memory slice.
pub fn crc32_bytes(data: &[u8]) -> u32 {
    crc32_update(0, data)
}

/// Streams `source` in 256 KiB chunks to compute its IEEE 802.3 CRC32.
pub fn crc32_source(source: &dyn ByteSource, cancel: &AtomicBool) -> Result<u32, CoreError> {
    let total = source.len();
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut offset = 0u64;
    let mut crc = 0u32;

    while offset < total {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let want = (total - offset).min(STREAM_CHUNK_BYTES as u64) as usize;
        let n = source.read_chunk(offset, &mut buf[..want])?;
        if n == 0 {
            break;
        }
        crc = crc32_update(crc, &buf[..n]);
        offset = offset.saturating_add(n as u64);
    }

    Ok(crc)
}

/// Computes the diff between `source` and `target` and encodes it as `format`.
///
/// Fails with [`CoreError::PatchError`] if the diff has more than [`MAX_PATCH_HUNKS`] hunks, or
/// if a Unified-Hex patch would be longer than [`MAX_PATCH_OUTPUT_BYTES`], the most any patch
/// import reads.
pub fn export_patch(
    source: &dyn ByteSource,
    target: &dyn ByteSource,
    format: PatchFormat,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, CoreError> {
    export_patch_with_hunk_limit(source, target, format, MAX_PATCH_HUNKS, cancel)
}

fn export_patch_with_hunk_limit(
    source: &dyn ByteSource,
    target: &dyn ByteSource,
    format: PatchFormat,
    max_hunks: usize,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, CoreError> {
    let mode = match format {
        PatchFormat::Ips => DiffMode::Aligned,
        PatchFormat::Bps | PatchFormat::UnifiedHex => DiffMode::Auto,
    };
    let diff = export_diff(source, target, mode, max_hunks, cancel)?;
    encode_patch(source, target, &diff, format, max_hunks, cancel)
}

/// Encodes a precomputed `diff` between `source` and `target` into `format`.
///
/// If `diff` cannot be used as-is, the diff is recomputed; that fails with
/// [`CoreError::PatchError`] if it has more than [`MAX_PATCH_HUNKS`] hunks. A Unified-Hex
/// export also fails if `diff` itself has more hunks than that, or if the patch would be longer
/// than [`MAX_PATCH_OUTPUT_BYTES`].
pub fn export_patch_from_diff(
    source: &dyn ByteSource,
    target: &dyn ByteSource,
    diff: &DiffResult,
    format: PatchFormat,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, CoreError> {
    encode_patch(source, target, diff, format, MAX_PATCH_HUNKS, cancel)
}

fn encode_patch(
    source: &dyn ByteSource,
    target: &dyn ByteSource,
    diff: &DiffResult,
    format: PatchFormat,
    max_hunks: usize,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, CoreError> {
    match format {
        PatchFormat::Ips => export_ips(source, target, diff, max_hunks, cancel),
        PatchFormat::Bps => export_bps(source, target, diff, max_hunks, cancel),
        PatchFormat::UnifiedHex => export_unified_hex(
            source,
            target,
            diff,
            max_hunks,
            MAX_PATCH_OUTPUT_BYTES,
            cancel,
        ),
    }
}

/// Computes a diff for export, holding at most `max_hunks` hunks in memory. A truncated
/// hunk list cannot describe the whole change, so it is reported as an error.
fn export_diff(
    source: &dyn ByteSource,
    target: &dyn ByteSource,
    mode: DiffMode,
    max_hunks: usize,
    cancel: &AtomicBool,
) -> Result<DiffResult, CoreError> {
    let diff = diff_sources(
        source,
        target,
        DiffOptions {
            mode,
            max_hunks,
            ..DiffOptions::default()
        },
        cancel,
        |_| {},
    )?;
    if diff.truncated {
        return Err(too_many_hunks_error(max_hunks));
    }
    Ok(diff)
}

fn too_many_hunks_error(max_hunks: usize) -> CoreError {
    CoreError::PatchError(format!(
        "diff has more than {max_hunks} changed regions; too fragmented to export as a patch"
    ))
}

/// Applies `patch_bytes` formatted as `format` onto `source`, returning the patched bytes.
pub fn apply_patch(
    source: &dyn ByteSource,
    patch_bytes: &[u8],
    format: PatchFormat,
) -> Result<Vec<u8>, CoreError> {
    match format {
        PatchFormat::Ips => apply_ips(source, patch_bytes),
        PatchFormat::Bps => apply_bps(source, patch_bytes),
        PatchFormat::UnifiedHex => apply_unified_hex(source, patch_bytes),
    }
}

/// Automatically detects the patch format of `patch_bytes` and applies it onto `source`.
pub fn apply_patch_auto(
    source: &dyn ByteSource,
    patch_bytes: &[u8],
) -> Result<(PatchFormat, Vec<u8>), CoreError> {
    let fmt = PatchFormat::detect(patch_bytes)
        .ok_or_else(|| CoreError::PatchError("unrecognized patch file format".to_owned()))?;
    let out = apply_patch(source, patch_bytes, fmt)?;
    Ok((fmt, out))
}

/// Reads a patch file of at most [`MAX_PATCH_OUTPUT_BYTES`] bytes.
///
/// The limit is enforced while reading, so pipes, FIFOs and character devices (whose
/// metadata length is 0) are bounded as well. Larger input fails with
/// [`std::io::ErrorKind::FileTooLarge`].
pub fn read_patch_file(path: &Path) -> std::io::Result<Vec<u8>> {
    read_patch_file_with_limit(path, MAX_PATCH_OUTPUT_BYTES)
}

fn read_patch_file_with_limit(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    let too_large = || {
        std::io::Error::new(
            std::io::ErrorKind::FileTooLarge,
            format!("patch input exceeds {limit} byte limit"),
        )
    };
    let file = File::open(path)?;
    let len = file.metadata()?.len();
    if len > limit {
        return Err(too_large());
    }
    let mut bytes = Vec::with_capacity(len as usize);
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(too_large());
    }
    Ok(bytes)
}

fn export_ips(
    source: &dyn ByteSource,
    target: &dyn ByteSource,
    diff: &DiffResult,
    max_hunks: usize,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, CoreError> {
    let owned_diff;
    let aligned_diff = if diff.mode_used == DiffMode::Aligned
        && !diff.truncated
        && diff.left_len == source.len()
        && diff.right_len == target.len()
    {
        diff
    } else {
        owned_diff = export_diff(source, target, DiffMode::Aligned, max_hunks, cancel)?;
        &owned_diff
    };

    let target_len = target.len();
    if target_len < source.len() && target_len > 0xFF_FFFF {
        return Err(CoreError::PatchError(
            "IPS truncation length exceeds 16 MiB (0xFFFFFF); use BPS instead".to_owned(),
        ));
    }

    let mut out = b"PATCH".to_vec();
    let mut payload_total = 0u64;

    for hunk in &aligned_diff.hunks {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        if hunk.right_len == 0 {
            continue;
        }
        let hunk_end = hunk
            .right_offset
            .checked_add(hunk.right_len)
            .ok_or_else(|| CoreError::PatchError("IPS offset overflow".to_owned()))?;
        let mut cur = hunk.right_offset;
        while cur < hunk_end {
            // Avoid emitting an IPS offset of 0x454F46 ("EOF") by backing up one byte.
            if cur == 0x454F46 {
                cur -= 1;
            }
            if cur >= 0x100_0000 {
                return Err(CoreError::PatchError(
                    "IPS offset >= 16 MiB is not representable; use BPS instead".to_owned(),
                ));
            }
            let chunk_len = (hunk_end - cur).min(0xFFFF) as usize;
            payload_total = payload_total.saturating_add(chunk_len as u64);
            if payload_total > MAX_EXPORT_PATCH_PAYLOAD_BYTES {
                return Err(CoreError::PatchError(format!(
                    "patch payload exceeds {} byte export limit",
                    MAX_EXPORT_PATCH_PAYLOAD_BYTES
                )));
            }

            let mut data = vec![0; chunk_len];
            if target.read_chunk(cur, &mut data)? != chunk_len {
                return Err(CoreError::PatchError(
                    "unexpected short read while exporting IPS".to_owned(),
                ));
            }

            let off_bytes = (cur as u32).to_be_bytes();
            out.extend_from_slice(&off_bytes[1..4]);

            if data.len() >= 16 && data.iter().all(|&b| b == data[0]) {
                out.extend_from_slice(&0u16.to_be_bytes());
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.push(data[0]);
            } else {
                out.extend_from_slice(&(data.len() as u16).to_be_bytes());
                out.extend_from_slice(&data);
            }

            cur += chunk_len as u64;
        }
    }

    out.extend_from_slice(b"EOF");
    if target_len < source.len() {
        let len_bytes = (target_len as u32).to_be_bytes();
        out.extend_from_slice(&len_bytes[1..4]);
    }
    Ok(out)
}

/// Most bytes the records of one IPS patch may write in total (1 GiB).
///
/// IPS offsets are 24-bit, so records only reach the first 16 MiB + 64 KiB of the output, and
/// writing more than this means they rewrite the same bytes over and over. An 8-byte RLE
/// record writes up to 65,535 bytes, so without a cap a patch that is mostly RLE records at
/// one offset costs time far out of proportion to its size.
const MAX_IPS_WRITTEN_BYTES: u64 = 4 * MAX_PATCH_OUTPUT_BYTES;

/// Adds `len` bytes to the running total that IPS records have written.
fn count_ips_write(written: &mut u64, len: usize) -> Result<(), CoreError> {
    *written += len as u64;
    if *written > MAX_IPS_WRITTEN_BYTES {
        return Err(CoreError::PatchError(format!(
            "IPS records write more than {MAX_IPS_WRITTEN_BYTES} bytes in total; \
             the patch rewrites the same bytes too many times"
        )));
    }
    Ok(())
}

fn apply_ips(source: &dyn ByteSource, patch_bytes: &[u8]) -> Result<Vec<u8>, CoreError> {
    if !patch_bytes.starts_with(b"PATCH") {
        return Err(CoreError::PatchError(
            "missing IPS 'PATCH' header".to_owned(),
        ));
    }
    if source.len() > MAX_PATCH_OUTPUT_BYTES {
        return Err(CoreError::PatchError(format!(
            "source exceeds {} byte in-memory patch application limit",
            MAX_PATCH_OUTPUT_BYTES
        )));
    }

    let mut output = read_source_into_vec(source)?;
    let mut pos = 5usize;
    let mut written = 0u64;

    loop {
        if pos + 3 > patch_bytes.len() {
            return Err(CoreError::PatchError(
                "unexpected EOF in IPS patch".to_owned(),
            ));
        }
        if &patch_bytes[pos..pos + 3] == b"EOF" {
            pos += 3;
            let rem = patch_bytes.len() - pos;
            if rem == 3 {
                let trunc_len = u32::from_be_bytes([
                    0,
                    patch_bytes[pos],
                    patch_bytes[pos + 1],
                    patch_bytes[pos + 2],
                ]) as usize;
                output.truncate(trunc_len);
                return Ok(output);
            } else if rem == 0 {
                return Ok(output);
            } else {
                return Err(CoreError::PatchError(
                    "invalid trailing bytes after IPS EOF marker".to_owned(),
                ));
            }
        }

        let offset = u32::from_be_bytes([
            0,
            patch_bytes[pos],
            patch_bytes[pos + 1],
            patch_bytes[pos + 2],
        ]) as usize;
        pos += 3;

        if pos + 2 > patch_bytes.len() {
            return Err(CoreError::PatchError(
                "truncated IPS record header".to_owned(),
            ));
        }
        let size = u16::from_be_bytes([patch_bytes[pos], patch_bytes[pos + 1]]) as usize;
        pos += 2;

        if size == 0 {
            if pos + 3 > patch_bytes.len() {
                return Err(CoreError::PatchError("truncated IPS RLE record".to_owned()));
            }
            let rle_len = u16::from_be_bytes([patch_bytes[pos], patch_bytes[pos + 1]]) as usize;
            let fill = patch_bytes[pos + 2];
            pos += 3;
            if rle_len == 0 {
                return Err(CoreError::PatchError(
                    "zero-length IPS RLE record".to_owned(),
                ));
            }
            let end = offset
                .checked_add(rle_len)
                .ok_or_else(|| CoreError::PatchError("IPS RLE end overflow".to_owned()))?;
            if end as u64 > MAX_PATCH_OUTPUT_BYTES {
                return Err(CoreError::PatchError(
                    "patched output exceeds size limit".to_owned(),
                ));
            }
            count_ips_write(&mut written, rle_len)?;
            if output.len() < end {
                output.resize(end, 0);
            }
            output[offset..end].fill(fill);
        } else {
            if pos + size > patch_bytes.len() {
                return Err(CoreError::PatchError(
                    "truncated IPS data record".to_owned(),
                ));
            }
            let end = offset
                .checked_add(size)
                .ok_or_else(|| CoreError::PatchError("IPS record end overflow".to_owned()))?;
            if end as u64 > MAX_PATCH_OUTPUT_BYTES {
                return Err(CoreError::PatchError(
                    "patched output exceeds size limit".to_owned(),
                ));
            }
            count_ips_write(&mut written, size)?;
            if output.len() < end {
                output.resize(end, 0);
            }
            output[offset..end].copy_from_slice(&patch_bytes[pos..pos + size]);
            pos += size;
        }
    }
}

fn bps_encode_vlq(out: &mut Vec<u8>, mut data: u64) {
    loop {
        let x = (data & 0x7F) as u8;
        data >>= 7;
        if data == 0 {
            out.push(0x80 | x);
            break;
        }
        out.push(x);
        data -= 1;
    }
}

fn bps_decode_vlq(bytes: &[u8], pos: &mut usize) -> Result<u64, CoreError> {
    let mut data = 0u64;
    let mut shift = 1u64;
    loop {
        let &b = bytes
            .get(*pos)
            .ok_or_else(|| CoreError::PatchError("unexpected EOF in BPS VLQ".to_owned()))?;
        *pos += 1;
        let term = (b & 0x7F) as u64;
        let part = term
            .checked_mul(shift)
            .ok_or_else(|| CoreError::PatchError("BPS VLQ overflow".to_owned()))?;
        data = data
            .checked_add(part)
            .ok_or_else(|| CoreError::PatchError("BPS VLQ overflow".to_owned()))?;
        if (b & 0x80) != 0 {
            return Ok(data);
        }
        shift = shift
            .checked_mul(128)
            .ok_or_else(|| CoreError::PatchError("BPS VLQ overflow".to_owned()))?;
        data = data
            .checked_add(shift)
            .ok_or_else(|| CoreError::PatchError("BPS VLQ overflow".to_owned()))?;
    }
}

fn bps_encode_signed(out: &mut Vec<u8>, delta: i128) -> Result<(), CoreError> {
    let neg = delta < 0;
    let mag = u64::try_from(delta.unsigned_abs())
        .map_err(|_| CoreError::PatchError("BPS relative offset overflow".to_owned()))?;
    let encoded = mag
        .checked_shl(1)
        .ok_or_else(|| CoreError::PatchError("BPS relative offset overflow".to_owned()))?
        | u64::from(neg);
    bps_encode_vlq(out, encoded);
    Ok(())
}

fn emit_bps_equal_run(
    out: &mut Vec<u8>,
    l_start: u64,
    r_start: u64,
    eq_len: u64,
    source_rel: &mut i128,
) -> Result<(), CoreError> {
    if eq_len == 0 {
        return Ok(());
    }
    if l_start == r_start {
        let cmd = (eq_len - 1)
            .checked_shl(2)
            .ok_or_else(|| CoreError::PatchError("BPS command length overflow".to_owned()))?;
        bps_encode_vlq(out, cmd);
    } else {
        let cmd = (eq_len - 1)
            .checked_shl(2)
            .ok_or_else(|| CoreError::PatchError("BPS command length overflow".to_owned()))?
            | 2;
        bps_encode_vlq(out, cmd);
        let delta = (l_start as i128) - *source_rel;
        bps_encode_signed(out, delta)?;
        *source_rel = (l_start as i128) + (eq_len as i128);
    }
    Ok(())
}

fn export_bps(
    source: &dyn ByteSource,
    target: &dyn ByteSource,
    diff: &DiffResult,
    max_hunks: usize,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, CoreError> {
    let needs_recompute =
        diff.truncated || !diff_hunks_valid_for_bps(diff, source.len(), target.len());
    let owned_diff;
    let active_diff = if needs_recompute {
        owned_diff = export_diff(source, target, DiffMode::Auto, max_hunks, cancel)?;
        &owned_diff
    } else {
        diff
    };

    let source_len = source.len();
    let target_len = target.len();
    let source_crc = crc32_source(source, cancel)?;
    let target_crc = crc32_source(target, cancel)?;

    let mut out = b"BPS1".to_vec();
    bps_encode_vlq(&mut out, source_len);
    bps_encode_vlq(&mut out, target_len);
    bps_encode_vlq(&mut out, 0); // metadata length

    let mut left_pos = 0u64;
    let mut right_pos = 0u64;
    let mut source_rel = 0i128;
    let mut literal_bytes = 0u64;

    for hunk in &active_diff.hunks {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let eq_len = hunk.left_offset - left_pos;
        emit_bps_equal_run(&mut out, left_pos, right_pos, eq_len, &mut source_rel)?;

        if hunk.right_len > 0 {
            literal_bytes = literal_bytes.saturating_add(hunk.right_len);
            if literal_bytes > MAX_EXPORT_PATCH_PAYLOAD_BYTES {
                return Err(CoreError::PatchError(format!(
                    "BPS literal payload exceeds {} byte export limit",
                    MAX_EXPORT_PATCH_PAYLOAD_BYTES
                )));
            }
            let cmd = (hunk.right_len - 1)
                .checked_shl(2)
                .ok_or_else(|| CoreError::PatchError("BPS command length overflow".to_owned()))?
                | 1;
            bps_encode_vlq(&mut out, cmd);

            let mut rem = hunk.right_len;
            let mut off = hunk.right_offset;
            let mut chunk = vec![0u8; rem.min(STREAM_CHUNK_BYTES as u64) as usize];
            while rem > 0 {
                if cancel.load(Ordering::Relaxed) {
                    return Err(CoreError::Cancelled);
                }
                let want = rem.min(chunk.len() as u64) as usize;
                let n = target.read_at(off, &mut chunk[..want])?;
                if n == 0 {
                    return Err(CoreError::PatchError(
                        "unexpected EOF reading target during BPS export".to_owned(),
                    ));
                }
                out.extend_from_slice(&chunk[..n]);
                off += n as u64;
                rem -= n as u64;
            }
        }

        left_pos = hunk.left_offset + hunk.left_len;
        right_pos = hunk.right_offset + hunk.right_len;
    }

    let tail_eq = source_len.saturating_sub(left_pos);
    if tail_eq != target_len.saturating_sub(right_pos) {
        return Err(CoreError::PatchError(
            "inconsistent trailing byte length in diff during BPS export".to_owned(),
        ));
    }
    emit_bps_equal_run(&mut out, left_pos, right_pos, tail_eq, &mut source_rel)?;

    out.extend_from_slice(&source_crc.to_le_bytes());
    out.extend_from_slice(&target_crc.to_le_bytes());
    let patch_crc = crc32_bytes(&out);
    out.extend_from_slice(&patch_crc.to_le_bytes());
    Ok(out)
}

fn diff_hunks_valid_for_bps(diff: &DiffResult, source_len: u64, target_len: u64) -> bool {
    if diff.left_len != source_len || diff.right_len != target_len {
        return false;
    }
    let mut left_pos = 0u64;
    let mut right_pos = 0u64;
    for h in &diff.hunks {
        if h.left_offset < left_pos || h.right_offset < right_pos {
            return false;
        }
        if h.left_offset - left_pos != h.right_offset - right_pos {
            return false;
        }
        let Some(next_l) = h.left_offset.checked_add(h.left_len) else {
            return false;
        };
        let Some(next_r) = h.right_offset.checked_add(h.right_len) else {
            return false;
        };
        left_pos = next_l;
        right_pos = next_r;
    }
    diff.left_len.checked_sub(left_pos) == diff.right_len.checked_sub(right_pos)
}

fn apply_bps(source: &dyn ByteSource, patch_bytes: &[u8]) -> Result<Vec<u8>, CoreError> {
    if patch_bytes.len() < 16 || &patch_bytes[..4] != b"BPS1" {
        return Err(CoreError::PatchError(
            "invalid or truncated BPS header".to_owned(),
        ));
    }

    let body_end = patch_bytes.len() - 4;
    let expected_patch_crc = u32::from_le_bytes(
        patch_bytes[body_end..patch_bytes.len()]
            .try_into()
            .expect("4 bytes"),
    );
    if crc32_bytes(&patch_bytes[..body_end]) != expected_patch_crc {
        return Err(CoreError::PatchError("BPS patch CRC32 mismatch".to_owned()));
    }

    let actions_end = patch_bytes.len() - 12;
    let source_crc = u32::from_le_bytes(
        patch_bytes[actions_end..actions_end + 4]
            .try_into()
            .expect("4 bytes"),
    );
    let target_crc = u32::from_le_bytes(
        patch_bytes[actions_end + 4..actions_end + 8]
            .try_into()
            .expect("4 bytes"),
    );

    let mut pos = 4usize;
    let source_size = bps_decode_vlq(&patch_bytes[..actions_end], &mut pos)?;
    let target_size = bps_decode_vlq(&patch_bytes[..actions_end], &mut pos)?;
    let meta_size = bps_decode_vlq(&patch_bytes[..actions_end], &mut pos)?;
    let meta_usize = usize::try_from(meta_size)
        .map_err(|_| CoreError::PatchError("BPS metadata size overflow".to_owned()))?;
    pos = pos
        .checked_add(meta_usize)
        .filter(|&end| end <= actions_end)
        .ok_or_else(|| CoreError::PatchError("BPS metadata exceeds patch bounds".to_owned()))?;

    if source.len() != source_size {
        return Err(CoreError::PatchError(format!(
            "BPS source length mismatch (expected {source_size} B, got {} B)",
            source.len()
        )));
    }
    let actual_source_crc = crc32_source(source, &AtomicBool::new(false))?;
    if actual_source_crc != source_crc {
        return Err(CoreError::PatchError(format!(
            "BPS source CRC32 mismatch (expected 0x{source_crc:08X}, got 0x{actual_source_crc:08X})"
        )));
    }
    if target_size > MAX_PATCH_OUTPUT_BYTES {
        return Err(CoreError::PatchError(format!(
            "BPS target size {target_size} exceeds {} byte limit",
            MAX_PATCH_OUTPUT_BYTES
        )));
    }

    let initial_cap = (target_size as usize).min(1024 * 1024);
    let mut output = Vec::with_capacity(initial_cap);
    let mut source_rel: i128 = 0;
    let mut target_rel: i128 = 0;

    while pos < actions_end {
        let action = bps_decode_vlq(&patch_bytes[..actions_end], &mut pos)?;
        let cmd = action & 3;
        let len = (action >> 2)
            .checked_add(1)
            .ok_or_else(|| CoreError::PatchError("BPS action length overflow".to_owned()))?;
        let out_pos = output.len() as u64;
        if out_pos.checked_add(len).is_none_or(|e| e > target_size) {
            return Err(CoreError::PatchError(
                "BPS action writes past target size".to_owned(),
            ));
        }

        match cmd {
            0 => {
                // SourceRead
                let len_usize = usize::try_from(len)
                    .map_err(|_| CoreError::PatchError("BPS SourceRead overflow".to_owned()))?;
                let start = output.len();
                output.resize(start + len_usize, 0);
                source.read_exact_at(out_pos, &mut output[start..start + len_usize])?;
            }
            1 => {
                // TargetRead
                let len_usize = usize::try_from(len)
                    .map_err(|_| CoreError::PatchError("BPS TargetRead overflow".to_owned()))?;
                let end = pos
                    .checked_add(len_usize)
                    .filter(|&e| e <= actions_end)
                    .ok_or_else(|| {
                        CoreError::PatchError("BPS TargetRead exceeds action stream".to_owned())
                    })?;
                output.extend_from_slice(&patch_bytes[pos..end]);
                pos = end;
            }
            2 => {
                // SourceCopy
                let raw = bps_decode_vlq(&patch_bytes[..actions_end], &mut pos)?;
                let delta = bps_decode_signed(raw);
                source_rel += delta;
                if source_rel < 0 {
                    return Err(CoreError::PatchError(
                        "BPS SourceCopy negative offset".to_owned(),
                    ));
                }
                let src_off = u64::try_from(source_rel).map_err(|_| {
                    CoreError::PatchError("BPS SourceCopy offset overflow".to_owned())
                })?;
                if src_off.checked_add(len).is_none_or(|e| e > source_size) {
                    return Err(CoreError::PatchError(
                        "BPS SourceCopy reads past source end".to_owned(),
                    ));
                }
                let len_usize = usize::try_from(len)
                    .map_err(|_| CoreError::PatchError("BPS SourceCopy overflow".to_owned()))?;
                let start = output.len();
                output.resize(start + len_usize, 0);
                source.read_exact_at(src_off, &mut output[start..start + len_usize])?;
                source_rel += len as i128;
            }
            3 => {
                // TargetCopy
                let raw = bps_decode_vlq(&patch_bytes[..actions_end], &mut pos)?;
                let delta = bps_decode_signed(raw);
                target_rel += delta;
                for _ in 0..len {
                    if target_rel < 0 {
                        return Err(CoreError::PatchError(
                            "BPS TargetCopy negative offset".to_owned(),
                        ));
                    }
                    let idx = usize::try_from(target_rel).map_err(|_| {
                        CoreError::PatchError("BPS TargetCopy offset overflow".to_owned())
                    })?;
                    let byte = *output.get(idx).ok_or_else(|| {
                        CoreError::PatchError("BPS TargetCopy references unwritten byte".to_owned())
                    })?;
                    output.push(byte);
                    target_rel += 1;
                }
            }
            _ => unreachable!(),
        }
    }

    if output.len() as u64 != target_size {
        return Err(CoreError::PatchError(format!(
            "BPS target length mismatch (expected {target_size} B, wrote {} B)",
            output.len()
        )));
    }
    let actual_target_crc = crc32_bytes(&output);
    if actual_target_crc != target_crc {
        return Err(CoreError::PatchError(format!(
            "BPS target CRC32 mismatch (expected 0x{target_crc:08X}, got 0x{actual_target_crc:08X})"
        )));
    }

    Ok(output)
}

fn bps_decode_signed(raw: u64) -> i128 {
    let mag = (raw >> 1) as i128;
    if (raw & 1) != 0 { -mag } else { mag }
}

/// Writes `diff` as Unified-Hex text of at most `max_output_bytes` bytes, the size every
/// importer accepts ([`MAX_PATCH_OUTPUT_BYTES`] outside tests).
fn export_unified_hex(
    source: &dyn ByteSource,
    target: &dyn ByteSource,
    diff: &DiffResult,
    max_hunks: usize,
    max_output_bytes: u64,
    cancel: &AtomicBool,
) -> Result<Vec<u8>, CoreError> {
    let owned_diff;
    let active_diff = if diff.left_len == source.len() && diff.right_len == target.len() {
        diff
    } else {
        owned_diff = export_diff(source, target, DiffMode::Auto, max_hunks, cancel)?;
        &owned_diff
    };

    if active_diff.truncated {
        return Err(CoreError::PatchError(
            "diff hunk list was truncated; recompute full diff or export BPS".to_owned(),
        ));
    }
    // Keep exports within what `apply_unified_hex` accepts.
    if active_diff.hunks.len() > max_hunks {
        return Err(too_many_hunks_error(max_hunks));
    }
    if active_diff.differing_bytes > UNIFIED_HEX_MAX_DIFF_BYTES {
        return Err(CoreError::PatchError(format!(
            "unified-hex diff exceeds {} byte limit (use BPS)",
            UNIFIED_HEX_MAX_DIFF_BYTES
        )));
    }

    let source_crc = crc32_source(source, cancel)?;
    let target_crc = crc32_source(target, cancel)?;

    let mut out = String::new();
    let _ = writeln!(out, "# Nybble Unified-Hex Patch v1");
    let _ = writeln!(
        out,
        "--- source (len={} crc32=0x{:08X})",
        source.len(),
        source_crc
    );
    let _ = writeln!(
        out,
        "+++ target (len={} crc32=0x{:08X})",
        target.len(),
        target_crc
    );

    for hunk in &active_diff.hunks {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let _ = writeln!(
            out,
            "@@ -0x{:08X},{} +0x{:08X},{} @@",
            hunk.left_offset, hunk.left_len, hunk.right_offset, hunk.right_len
        );
        check_unified_hex_size(&out, max_output_bytes)?;
        write_unified_hex_lines(
            &mut out,
            '-',
            source,
            hunk.left_offset,
            hunk.left_len,
            max_output_bytes,
        )?;
        write_unified_hex_lines(
            &mut out,
            '+',
            target,
            hunk.right_offset,
            hunk.right_len,
            max_output_bytes,
        )?;
    }
    check_unified_hex_size(&out, max_output_bytes)?;

    Ok(out.into_bytes())
}

/// Fails once the Unified-Hex text written so far is longer than `max_output_bytes`, the size a
/// patch can have to be imported again.
fn check_unified_hex_size(out: &str, max_output_bytes: u64) -> Result<(), CoreError> {
    if out.len() as u64 > max_output_bytes {
        return Err(CoreError::PatchError(format!(
            "unified-hex patch would exceed the {max_output_bytes} byte import limit (use BPS)"
        )));
    }
    Ok(())
}

fn write_unified_hex_lines(
    out: &mut String,
    prefix: char,
    source: &dyn ByteSource,
    offset: u64,
    len: u64,
    max_output_bytes: u64,
) -> Result<(), CoreError> {
    if len == 0 {
        return Ok(());
    }
    let len_usize = usize::try_from(len)
        .map_err(|_| CoreError::PatchError("unified-hex hunk length overflow".to_owned()))?;
    let bytes = source.read_vec(offset, len_usize)?;
    if bytes.len() != len_usize {
        return Err(CoreError::PatchError(
            "unexpected short read during unified-hex export".to_owned(),
        ));
    }

    for (line_idx, chunk) in bytes.chunks(16).enumerate() {
        let line_off = offset.saturating_add((line_idx * 16) as u64);
        let _ = write!(out, "{prefix} {line_off:08X}:");
        for &b in chunk {
            let _ = write!(out, " {b:02X}");
        }
        let pad = (16 - chunk.len()) * 3;
        for _ in 0..pad {
            out.push(' ');
        }
        out.push_str(" | ");
        for &b in chunk {
            out.push(if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            });
        }
        out.push('\n');
        check_unified_hex_size(out, max_output_bytes)?;
    }
    Ok(())
}

#[derive(Debug)]
struct ParsedHexHunk {
    left_offset: u64,
    left_len: u64,
    right_len: u64,
    expected_left: Vec<u8>,
    replacement: Vec<u8>,
}

fn apply_unified_hex(source: &dyn ByteSource, patch_bytes: &[u8]) -> Result<Vec<u8>, CoreError> {
    apply_unified_hex_with_hunk_limit(source, patch_bytes, MAX_PATCH_HUNKS)
}

fn apply_unified_hex_with_hunk_limit(
    source: &dyn ByteSource,
    patch_bytes: &[u8],
    max_hunks: usize,
) -> Result<Vec<u8>, CoreError> {
    let text = std::str::from_utf8(patch_bytes)
        .map_err(|_| CoreError::PatchError("unified-hex patch must be valid UTF-8".to_owned()))?;

    let mut expected_src_len: Option<u64> = None;
    let mut expected_src_crc: Option<u32> = None;
    let mut expected_dst_len: Option<u64> = None;
    let mut expected_dst_crc: Option<u32> = None;
    let mut hunks: Vec<ParsedHexHunk> = Vec::new();
    let mut current: Option<ParsedHexHunk> = None;
    let mut saw_header = false;

    for (line_no, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("--- ") {
            if current.is_some() {
                return Err(CoreError::PatchError(format!(
                    "unexpected '---' header inside hunk at line {}",
                    line_no + 1
                )));
            }
            let (l, c) = parse_header_meta(rest);
            if expected_src_len.is_none() {
                expected_src_len = l;
            }
            if expected_src_crc.is_none() {
                expected_src_crc = c;
            }
            saw_header = true;
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("+++ ") {
            if current.is_some() {
                return Err(CoreError::PatchError(format!(
                    "unexpected '+++' header inside hunk at line {}",
                    line_no + 1
                )));
            }
            let (l, c) = parse_header_meta(rest);
            if expected_dst_len.is_none() {
                expected_dst_len = l;
            }
            if expected_dst_crc.is_none() {
                expected_dst_crc = c;
            }
            saw_header = true;
            continue;
        }
        if trimmed.starts_with("@@") {
            if let Some(prev) = current.take() {
                finalize_parsed_hunk(&prev)?;
                hunks.push(prev);
            }
            if hunks.len() >= max_hunks {
                return Err(CoreError::PatchError(format!(
                    "unified-hex patch has more than {max_hunks} hunks (line {})",
                    line_no + 1
                )));
            }
            current = Some(parse_hunk_header(trimmed, line_no + 1)?);
            saw_header = true;
            continue;
        }
        if let Some(rest) = line.strip_prefix('-') {
            let hunk = current.as_mut().ok_or_else(|| {
                CoreError::PatchError(format!("'-' line outside hunk at line {}", line_no + 1))
            })?;
            let bytes = parse_hex_payload_line(rest, line_no + 1)?;
            hunk.expected_left.extend_from_slice(&bytes);
            continue;
        }
        if let Some(rest) = line.strip_prefix('+') {
            let hunk = current.as_mut().ok_or_else(|| {
                CoreError::PatchError(format!("'+' line outside hunk at line {}", line_no + 1))
            })?;
            let bytes = parse_hex_payload_line(rest, line_no + 1)?;
            hunk.replacement.extend_from_slice(&bytes);
            continue;
        }
        return Err(CoreError::PatchError(format!(
            "unrecognized unified-hex patch line {}",
            line_no + 1
        )));
    }

    if let Some(last) = current.take() {
        finalize_parsed_hunk(&last)?;
        hunks.push(last);
    }

    if !saw_header && hunks.is_empty() {
        return Err(CoreError::PatchError(
            "empty or unrecognized unified-hex patch".to_owned(),
        ));
    }

    if let Some(exp_len) = expected_src_len
        && source.len() != exp_len
    {
        return Err(CoreError::PatchError(format!(
            "unified-hex source length mismatch (expected {exp_len} B, got {} B)",
            source.len()
        )));
    }
    if let Some(exp_crc) = expected_src_crc {
        let actual = crc32_source(source, &AtomicBool::new(false))?;
        if actual != exp_crc {
            return Err(CoreError::PatchError(format!(
                "unified-hex source CRC32 mismatch (expected 0x{exp_crc:08X}, got 0x{actual:08X})"
            )));
        }
    }

    let mut output = Vec::new();
    let mut cursor = 0u64;
    let source_len = source.len();

    for hunk in &hunks {
        if hunk.left_offset < cursor {
            return Err(CoreError::PatchError(
                "overlapping or out-of-order unified-hex hunks".to_owned(),
            ));
        }
        let hunk_end = hunk
            .left_offset
            .checked_add(hunk.left_len)
            .filter(|&e| e <= source_len)
            .ok_or_else(|| {
                CoreError::PatchError("unified-hex hunk exceeds source EOF".to_owned())
            })?;

        let copy_len = hunk.left_offset - cursor;
        if (output.len() as u64).saturating_add(copy_len) > MAX_PATCH_OUTPUT_BYTES {
            return Err(CoreError::PatchError(
                "patched output exceeds size limit".to_owned(),
            ));
        }
        append_source_slice(source, cursor, copy_len, &mut output)?;

        if !hunk.expected_left.is_empty() {
            let actual = source.read_vec(hunk.left_offset, hunk.expected_left.len())?;
            if actual != hunk.expected_left {
                return Err(CoreError::PatchError(format!(
                    "unified-hex source context mismatch at offset 0x{:X}",
                    hunk.left_offset
                )));
            }
        }

        if (output.len() as u64).saturating_add(hunk.replacement.len() as u64)
            > MAX_PATCH_OUTPUT_BYTES
        {
            return Err(CoreError::PatchError(
                "patched output exceeds size limit".to_owned(),
            ));
        }
        output.extend_from_slice(&hunk.replacement);
        cursor = hunk_end;
    }

    let tail_len = source_len.saturating_sub(cursor);
    if (output.len() as u64).saturating_add(tail_len) > MAX_PATCH_OUTPUT_BYTES {
        return Err(CoreError::PatchError(
            "patched output exceeds size limit".to_owned(),
        ));
    }
    append_source_slice(source, cursor, tail_len, &mut output)?;

    if let Some(exp_len) = expected_dst_len
        && output.len() as u64 != exp_len
    {
        return Err(CoreError::PatchError(format!(
            "unified-hex target length mismatch (expected {exp_len} B, got {} B)",
            output.len()
        )));
    }
    if let Some(exp_crc) = expected_dst_crc {
        let actual = crc32_bytes(&output);
        if actual != exp_crc {
            return Err(CoreError::PatchError(format!(
                "unified-hex target CRC32 mismatch (expected 0x{exp_crc:08X}, got 0x{actual:08X})"
            )));
        }
    }

    Ok(output)
}

fn finalize_parsed_hunk(hunk: &ParsedHexHunk) -> Result<(), CoreError> {
    if !hunk.expected_left.is_empty() && hunk.expected_left.len() as u64 != hunk.left_len {
        return Err(CoreError::PatchError(format!(
            "unified-hex '-' byte count ({}) does not match hunk left_len ({})",
            hunk.expected_left.len(),
            hunk.left_len
        )));
    }
    if hunk.replacement.len() as u64 != hunk.right_len {
        return Err(CoreError::PatchError(format!(
            "unified-hex '+' byte count ({}) does not match hunk right_len ({})",
            hunk.replacement.len(),
            hunk.right_len
        )));
    }
    Ok(())
}

fn parse_header_meta(rest: &str) -> (Option<u64>, Option<u32>) {
    let mut len = None;
    let mut crc = None;
    for tok in rest.split(|c: char| c.is_whitespace() || matches!(c, '(' | ')')) {
        if let Some(v) = tok.strip_prefix("len=") {
            len = v.parse::<u64>().ok();
        } else if let Some(v) = tok.strip_prefix("crc32=") {
            let hex = v
                .strip_prefix("0x")
                .or_else(|| v.strip_prefix("0X"))
                .unwrap_or(v);
            crc = u32::from_str_radix(hex, 16).ok();
        }
    }
    (len, crc)
}

fn parse_hunk_header(trimmed: &str, line_no: usize) -> Result<ParsedHexHunk, CoreError> {
    let inner = trimmed
        .strip_prefix("@@")
        .and_then(|s| s.strip_suffix("@@"))
        .ok_or_else(|| CoreError::PatchError(format!("malformed hunk header at line {line_no}")))?
        .trim();
    let mut parts = inner.split_whitespace();
    let left_spec = parts
        .next()
        .and_then(|s| s.strip_prefix('-'))
        .ok_or_else(|| CoreError::PatchError(format!("missing '-' span at line {line_no}")))?;
    let right_spec = parts
        .next()
        .and_then(|s| s.strip_prefix('+'))
        .ok_or_else(|| CoreError::PatchError(format!("missing '+' span at line {line_no}")))?;
    let (left_offset, left_len) = parse_hunk_span(left_spec, line_no)?;
    let (_, right_len) = parse_hunk_span(right_spec, line_no)?;
    Ok(ParsedHexHunk {
        left_offset,
        left_len,
        right_len,
        expected_left: Vec::new(),
        replacement: Vec::new(),
    })
}

fn parse_hunk_span(spec: &str, line_no: usize) -> Result<(u64, u64), CoreError> {
    let (off_s, len_s) = spec.split_once(',').ok_or_else(|| {
        CoreError::PatchError(format!("malformed hunk span '{spec}' at line {line_no}"))
    })?;
    let off_hex = off_s
        .strip_prefix("0x")
        .or_else(|| off_s.strip_prefix("0X"))
        .unwrap_or(off_s);
    let offset = u64::from_str_radix(off_hex, 16).map_err(|_| {
        CoreError::PatchError(format!(
            "invalid hunk hex offset '{off_s}' at line {line_no}"
        ))
    })?;
    let len = len_s.parse::<u64>().map_err(|_| {
        CoreError::PatchError(format!("invalid hunk length '{len_s}' at line {line_no}"))
    })?;
    Ok((offset, len))
}

fn parse_hex_payload_line(rest: &str, line_no: usize) -> Result<Vec<u8>, CoreError> {
    let before_ascii = match rest.split_once('|') {
        Some((lhs, _)) => lhs,
        None => rest,
    };
    let hex_part = match before_ascii.split_once(':') {
        Some((_, rhs)) => rhs,
        None => before_ascii,
    };
    parse_hex_pattern(hex_part)
        .map_err(|e| CoreError::PatchError(format!("invalid hex at line {line_no}: {e}")))
}

fn read_source_into_vec(source: &dyn ByteSource) -> Result<Vec<u8>, CoreError> {
    let mut out = Vec::with_capacity(source.len() as usize);
    append_source_slice(source, 0, source.len(), &mut out)?;
    Ok(out)
}

fn append_source_slice(
    source: &dyn ByteSource,
    start: u64,
    len: u64,
    out: &mut Vec<u8>,
) -> Result<(), CoreError> {
    let mut rem = len;
    let mut off = start;
    let mut buf = vec![0u8; len.clamp(1, STREAM_CHUNK_BYTES as u64) as usize];
    while rem > 0 {
        let want = rem.min(buf.len() as u64) as usize;
        let n = source.read_at(off, &mut buf[..want])?;
        if n == 0 {
            return Err(CoreError::PatchError(
                "unexpected short read from source".to_owned(),
            ));
        }
        out.extend_from_slice(&buf[..n]);
        off += n as u64;
        rem -= n as u64;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SliceSource;

    const FORMATS: [PatchFormat; 3] = [PatchFormat::Ips, PatchFormat::Bps, PatchFormat::UnifiedHex];

    /// 1 KiB source and target that differ in one byte of every 32, giving 32 separate hunks
    /// in both aligned and structural mode.
    fn fragmented_pair() -> (Vec<u8>, Vec<u8>) {
        let source: Vec<u8> = (0..1024u32).map(|i| (i % 251) as u8).collect();
        let mut target = source.clone();
        for i in (16..target.len()).step_by(32) {
            target[i] ^= 0xFF;
        }
        (source, target)
    }

    fn full_diff(
        source: &dyn ByteSource,
        target: &dyn ByteSource,
        format: PatchFormat,
    ) -> DiffResult {
        let mode = match format {
            PatchFormat::Ips => DiffMode::Aligned,
            PatchFormat::Bps | PatchFormat::UnifiedHex => DiffMode::Auto,
        };
        let options = DiffOptions {
            mode,
            max_hunks: usize::MAX,
            ..DiffOptions::default()
        };
        diff_sources(source, target, options, &AtomicBool::new(false), |_| {}).unwrap()
    }

    fn assert_too_many_hunks(result: Result<Vec<u8>, CoreError>, format: PatchFormat) {
        match result {
            Err(CoreError::PatchError(msg)) => {
                assert!(msg.contains("changed regions"), "{format:?}: {msg}");
            }
            other => panic!("{format:?}: expected a hunk-limit error, got {other:?}"),
        }
    }

    #[test]
    fn export_fails_instead_of_collecting_more_hunks_than_the_limit() {
        let cancel = AtomicBool::new(false);
        let (source, target) = fragmented_pair();
        let (source, target_src) = (SliceSource::from(source), SliceSource::from(target.clone()));
        // Diff with impossible lengths, so every encoder has to recompute it.
        let stale = DiffResult {
            mode_used: DiffMode::Aligned,
            left_len: 1,
            right_len: 1,
            hunks: Vec::new(),
            differing_bytes: 0,
            truncated: false,
        };
        for format in FORMATS {
            let hunks = full_diff(&source, &target_src, format).hunks.len();
            assert_eq!(hunks, 32, "{format:?}");

            let limited =
                export_patch_with_hunk_limit(&source, &target_src, format, hunks - 1, &cancel);
            assert_too_many_hunks(limited, format);
            let limited = encode_patch(&source, &target_src, &stale, format, hunks - 1, &cancel);
            assert_too_many_hunks(limited, format);

            // At the limit, both paths still produce a working patch.
            let patch =
                export_patch_with_hunk_limit(&source, &target_src, format, hunks, &cancel).unwrap();
            assert_eq!(
                apply_patch(&source, &patch, format).unwrap(),
                target,
                "{format:?}"
            );
            let patch = encode_patch(&source, &target_src, &stale, format, hunks, &cancel).unwrap();
            assert_eq!(
                apply_patch(&source, &patch, format).unwrap(),
                target,
                "{format:?}"
            );
        }

        // A precomputed diff is not truncated by the recompute path, but a Unified-Hex export of
        // it must still stay within the hunk count that the importer accepts.
        let diff = full_diff(&source, &target_src, PatchFormat::UnifiedHex);
        let hunks = diff.hunks.len();
        let limited = encode_patch(
            &source,
            &target_src,
            &diff,
            PatchFormat::UnifiedHex,
            hunks - 1,
            &cancel,
        );
        assert_too_many_hunks(limited, PatchFormat::UnifiedHex);
    }

    #[test]
    fn unified_hex_export_stays_within_the_import_size_limit() {
        // Regression: the exporter capped hunks and changed bytes but not the text it wrote, so a
        // diff with many short hunks gave a .hexpatch over MAX_PATCH_OUTPUT_BYTES, which no
        // importer accepts. Lower limits stand in for the real one here.
        let cancel = AtomicBool::new(false);
        let (source, target) = fragmented_pair();
        let (source, target_src) = (SliceSource::from(source), SliceSource::from(target.clone()));
        let diff = full_diff(&source, &target_src, PatchFormat::UnifiedHex);
        let export = |max_output_bytes| {
            export_unified_hex(
                &source,
                &target_src,
                &diff,
                MAX_PATCH_HUNKS,
                max_output_bytes,
                &cancel,
            )
        };
        let full = export(u64::MAX).unwrap();
        let size = full.len() as u64;

        // A patch of exactly the limit is written in full and still applies.
        assert_eq!(export(size).unwrap(), full);
        assert_eq!(
            apply_patch(&source, &full, PatchFormat::UnifiedHex).unwrap(),
            target
        );

        // A lower limit fails with a hint to use BPS, whether the header, a hunk header or a hex
        // line goes over it.
        for limit in [size - 1, size / 2, 40, 0] {
            match export(limit) {
                Err(CoreError::PatchError(msg)) => assert!(
                    msg.contains(&format!("the {limit} byte import limit (use BPS)")),
                    "{msg}"
                ),
                other => panic!("limit {limit}: expected a size error, got {other:?}"),
            }
        }
    }

    #[test]
    fn bps_export_of_a_truncation_needs_only_one_hunk() {
        // Deleted bytes carry no payload, so a large truncation must stay exportable.
        let cancel = AtomicBool::new(false);
        let source: Vec<u8> = (0..=255u8).cycle().take(64 * 1024).collect();
        let target = source[..100].to_vec();
        let (source, target_src) = (SliceSource::from(source), SliceSource::from(target.clone()));
        let patch =
            export_patch_with_hunk_limit(&source, &target_src, PatchFormat::Bps, 1, &cancel)
                .unwrap();
        assert_eq!(
            apply_patch(&source, &patch, PatchFormat::Bps).unwrap(),
            target
        );
    }

    #[test]
    fn unified_hex_apply_rejects_more_hunks_than_the_limit() {
        const LIMIT: usize = 64;
        let source = SliceSource::from(vec![0u8; 4]);
        let empty_hunk = "@@ -0x0,0 +0x0,0 @@\n";
        let insert_hunk = "@@ -0x0,0 +0x0,1 @@\n+ 41\n";
        for hunk in [empty_hunk, insert_hunk] {
            let patch = hunk.repeat(LIMIT + 1);
            match apply_unified_hex_with_hunk_limit(&source, patch.as_bytes(), LIMIT) {
                Err(CoreError::PatchError(msg)) => {
                    assert!(msg.contains("more than 64 hunks"), "{msg}");
                }
                other => panic!("expected a hunk-count error, got {other:?}"),
            }
        }

        let patch = empty_hunk.repeat(LIMIT);
        let out = apply_unified_hex_with_hunk_limit(&source, patch.as_bytes(), LIMIT).unwrap();
        assert_eq!(out, vec![0u8; 4]);
        let patch = insert_hunk.repeat(LIMIT);
        let out = apply_unified_hex_with_hunk_limit(&source, patch.as_bytes(), LIMIT).unwrap();
        let mut expected = vec![0x41u8; LIMIT];
        expected.extend_from_slice(&[0u8; 4]);
        assert_eq!(out, expected);
    }

    #[test]
    fn read_patch_file_enforces_the_limit_while_reading() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("p.bps");
        std::fs::write(&path, [7u8; 64]).unwrap();
        assert_eq!(
            read_patch_file_with_limit(&path, 64).unwrap(),
            vec![7u8; 64]
        );
        let err = read_patch_file_with_limit(&path, 63).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::FileTooLarge);
        assert!(err.to_string().contains("63 byte limit"), "{err}");

        // Character devices and pipes report length 0, so only the bounded read stops them.
        #[cfg(unix)]
        {
            let err = read_patch_file_with_limit(Path::new("/dev/zero"), 4096).unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::FileTooLarge);
        }
    }
}
