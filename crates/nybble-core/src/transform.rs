use crate::CoreError;

/// Maximum byte span accepted by in-place fill, insert, or transform operations (64 MiB).
pub const MAX_TRANSFORM_BYTES: u64 = 64 * 1024 * 1024;

/// Pattern used to populate a byte range or insert a generated block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FillPattern {
    /// Repeating non-empty byte sequence (e.g. `[0x00]`, `[0xDE, 0xAD, 0xBE, 0xEF]`).
    Bytes(Vec<u8>),
    /// Arithmetic byte progression (`start.wrapping_add(i.wrapping_mul(step))`).
    Incrementing { start: u8, step: u8 },
}

/// Bitwise, arithmetic, and endianness-swapping transforms applied across a byte slice.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ByteTransform {
    /// Repeating-key bitwise XOR (`buf[i] ^= key[i % key.len()]`).
    Xor(Vec<u8>),
    /// Bitwise inversion (`!b`).
    Not,
    /// Bitwise AND with mask (`b & mask`).
    And(u8),
    /// Bitwise OR with mask (`b | mask`).
    Or(u8),
    /// Wrapping byte addition (`b.wrapping_add(delta)`).
    Add(u8),
    /// Wrapping byte subtraction (`b.wrapping_sub(delta)`).
    Sub(u8),
    /// Logical shift left by `0..=7` bits (`b << n`).
    ShiftLeft(u8),
    /// Logical shift right by `0..=7` bits (`b >> n`).
    ShiftRight(u8),
    /// Rotate left by `0..=7` bits (`b.rotate_left(n)`).
    RotateLeft(u8),
    /// Rotate right by `0..=7` bits (`b.rotate_right(n)`).
    RotateRight(u8),
    /// Reverse byte order in every complete 2-byte chunk.
    ByteSwap16,
    /// Reverse byte order in every complete 4-byte chunk.
    ByteSwap32,
    /// Reverse byte order in every complete 8-byte chunk.
    ByteSwap64,
}

/// Generates `len` bytes matching `pattern`.
pub fn generate_fill_bytes(pattern: &FillPattern, len: usize) -> Result<Vec<u8>, CoreError> {
    if (len as u64) > MAX_TRANSFORM_BYTES {
        return Err(CoreError::TransformError(format!(
            "fill length {len} exceeds maximum {} bytes",
            MAX_TRANSFORM_BYTES
        )));
    }
    match pattern {
        FillPattern::Bytes(seq) => {
            if seq.is_empty() {
                return Err(CoreError::TransformError(
                    "fill pattern must not be empty".to_owned(),
                ));
            }
            if len == 0 {
                return Ok(Vec::new());
            }
            let mut out = vec![0u8; len];
            if seq.len() == 1 {
                out.fill(seq[0]);
            } else {
                for (i, slot) in out.iter_mut().enumerate() {
                    *slot = seq[i % seq.len()];
                }
            }
            Ok(out)
        }
        FillPattern::Incrementing { start, step } => {
            let mut out = Vec::with_capacity(len);
            let mut cur = *start;
            for _ in 0..len {
                out.push(cur);
                cur = cur.wrapping_add(*step);
            }
            Ok(out)
        }
    }
}

/// Validates `transform` parameters without reading or mutating any byte slice.
pub fn validate_transform(transform: &ByteTransform) -> Result<(), CoreError> {
    match transform {
        ByteTransform::Xor(key) if key.is_empty() => Err(CoreError::TransformError(
            "XOR key must not be empty".to_owned(),
        )),
        ByteTransform::ShiftLeft(bits) | ByteTransform::ShiftRight(bits) if *bits >= 8 => Err(
            CoreError::TransformError(format!("bit shift {bits} must be in 0..=7")),
        ),
        ByteTransform::RotateLeft(bits) | ByteTransform::RotateRight(bits) if *bits >= 8 => Err(
            CoreError::TransformError(format!("bit rotate {bits} must be in 0..=7")),
        ),
        _ => Ok(()),
    }
}

/// Applies `transform` in place across `buf`.
pub fn apply_transform_in_place(
    buf: &mut [u8],
    transform: &ByteTransform,
) -> Result<(), CoreError> {
    if (buf.len() as u64) > MAX_TRANSFORM_BYTES {
        return Err(CoreError::TransformError(format!(
            "transform length {} exceeds maximum {} bytes",
            buf.len(),
            MAX_TRANSFORM_BYTES
        )));
    }
    validate_transform(transform)?;
    match transform {
        ByteTransform::Xor(key) => {
            if key.is_empty() {
                return Err(CoreError::TransformError(
                    "XOR key must not be empty".to_owned(),
                ));
            }
            for (i, b) in buf.iter_mut().enumerate() {
                *b ^= key[i % key.len()];
            }
        }
        ByteTransform::Not => {
            for b in buf.iter_mut() {
                *b = !*b;
            }
        }
        ByteTransform::And(mask) => {
            for b in buf.iter_mut() {
                *b &= *mask;
            }
        }
        ByteTransform::Or(mask) => {
            for b in buf.iter_mut() {
                *b |= *mask;
            }
        }
        ByteTransform::Add(delta) => {
            for b in buf.iter_mut() {
                *b = b.wrapping_add(*delta);
            }
        }
        ByteTransform::Sub(delta) => {
            for b in buf.iter_mut() {
                *b = b.wrapping_sub(*delta);
            }
        }
        ByteTransform::ShiftLeft(bits) => {
            if *bits > 7 {
                return Err(CoreError::TransformError(format!(
                    "bit shift count {bits} must be 0..=7"
                )));
            }
            for b in buf.iter_mut() {
                *b <<= *bits;
            }
        }
        ByteTransform::ShiftRight(bits) => {
            if *bits > 7 {
                return Err(CoreError::TransformError(format!(
                    "bit shift count {bits} must be 0..=7"
                )));
            }
            for b in buf.iter_mut() {
                *b >>= *bits;
            }
        }
        ByteTransform::RotateLeft(bits) => {
            if *bits > 7 {
                return Err(CoreError::TransformError(format!(
                    "bit rotate count {bits} must be 0..=7"
                )));
            }
            let shift = u32::from(*bits);
            for b in buf.iter_mut() {
                *b = b.rotate_left(shift);
            }
        }
        ByteTransform::RotateRight(bits) => {
            if *bits > 7 {
                return Err(CoreError::TransformError(format!(
                    "bit rotate count {bits} must be 0..=7"
                )));
            }
            let shift = u32::from(*bits);
            for b in buf.iter_mut() {
                *b = b.rotate_right(shift);
            }
        }
        ByteTransform::ByteSwap16 => {
            for chunk in buf.as_chunks_mut::<2>().0 {
                chunk.reverse();
            }
        }
        ByteTransform::ByteSwap32 => {
            for chunk in buf.as_chunks_mut::<4>().0 {
                chunk.reverse();
            }
        }
        ByteTransform::ByteSwap64 => {
            for chunk in buf.as_chunks_mut::<8>().0 {
                chunk.reverse();
            }
        }
    }
    Ok(())
}
