use crate::CoreError;

/// Editable fields exposed by [`DataInspector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InspectorField {
    U8,
    I8,
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    F16,
    F32,
    F64,
    Utf8,
    Utf16,
    Uleb128,
    Sleb128,
    UnixTime32,
    UnixTime64,
    UnixTimeMs,
    FileTime,
    DosDateTime,
    Uuid,
    Rgb8,
    Rgba8,
}

impl InspectorField {
    /// Ordered list of editable inspector fields.
    pub const ALL: &'static [Self] = &[
        Self::U8,
        Self::I8,
        Self::U16,
        Self::I16,
        Self::U32,
        Self::I32,
        Self::U64,
        Self::I64,
        Self::F16,
        Self::F32,
        Self::F64,
        Self::Utf8,
        Self::Utf16,
        Self::Uleb128,
        Self::Sleb128,
        Self::UnixTime32,
        Self::UnixTime64,
        Self::UnixTimeMs,
        Self::FileTime,
        Self::DosDateTime,
        Self::Uuid,
        Self::Rgb8,
        Self::Rgba8,
    ];

    /// Compact display label.
    pub fn label(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::I8 => "i8",
            Self::U16 => "u16",
            Self::I16 => "i16",
            Self::U32 => "u32",
            Self::I32 => "i32",
            Self::U64 => "u64",
            Self::I64 => "i64",
            Self::F16 => "f16",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Utf8 => "UTF-8",
            Self::Utf16 => "UTF-16",
            Self::Uleb128 => "ULEB128",
            Self::Sleb128 => "SLEB128",
            Self::UnixTime32 => "Unix32",
            Self::UnixTime64 => "Unix64",
            Self::UnixTimeMs => "UnixMs",
            Self::FileTime => "FILETIME",
            Self::DosDateTime => "DOS Time",
            Self::Uuid => "UUID",
            Self::Rgb8 => "RGB8",
            Self::Rgba8 => "RGBA8",
        }
    }

    /// Fixed encoded width in bytes, or `None` for variable-length types.
    pub fn byte_len(self) -> Option<usize> {
        match self {
            Self::U8 | Self::I8 => Some(1),
            Self::U16 | Self::I16 | Self::F16 => Some(2),
            Self::Rgb8 => Some(3),
            Self::U32
            | Self::I32
            | Self::F32
            | Self::UnixTime32
            | Self::DosDateTime
            | Self::Rgba8 => Some(4),
            Self::U64
            | Self::I64
            | Self::F64
            | Self::UnixTime64
            | Self::UnixTimeMs
            | Self::FileTime => Some(8),
            Self::Uuid => Some(16),
            Self::Utf8 | Self::Utf16 | Self::Uleb128 | Self::Sleb128 => None,
        }
    }
}

/// Byte order used by [`DataInspector`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Endianness {
    /// Little-endian (LSB first, x86/ARM default).
    #[default]
    Little,
    /// Big-endian (MSB first, network/Mach-O/PNG).
    Big,
}

impl Endianness {
    /// Returns the toggled endianness.
    pub fn toggled(self) -> Self {
        match self {
            Self::Little => Self::Big,
            Self::Big => Self::Little,
        }
    }

    /// Short display badge (`LE` / `BE`).
    pub fn label(self) -> &'static str {
        match self {
            Self::Little => "LE",
            Self::Big => "BE",
        }
    }
}

/// Decoded primitive representations of up to 16 bytes starting at the cursor.
#[derive(Debug, Clone, PartialEq)]
pub struct InspectorValues {
    /// Binary bit string of byte 0 (`"01001101"`).
    pub binary_bits: Option<String>,
    /// Unsigned 8-bit integer.
    pub u8_val: Option<u8>,
    /// Signed 8-bit integer.
    pub i8_val: Option<i8>,
    /// Unsigned 16-bit integer.
    pub u16_val: Option<u16>,
    /// Signed 16-bit integer.
    pub i16_val: Option<i16>,
    /// Unsigned 32-bit integer.
    pub u32_val: Option<u32>,
    /// Signed 32-bit integer.
    pub i32_val: Option<i32>,
    /// Unsigned 64-bit integer.
    pub u64_val: Option<u64>,
    /// Signed 64-bit integer.
    pub i64_val: Option<i64>,
    /// IEEE-754 16-bit half-precision float promoted to `f32`.
    pub f16_val: Option<f32>,
    /// IEEE-754 32-bit float.
    pub f32_val: Option<f32>,
    /// IEEE-754 64-bit float.
    pub f64_val: Option<f64>,
    /// First valid UTF-8 scalar value starting at byte 0.
    pub utf8_char: Option<char>,
    /// UTF-16 code unit / decoded scalar starting at bytes 0..2.
    pub utf16_char: Option<String>,
    /// Valid Unicode scalar decoded from UTF-16 bytes (used for edit seeding).
    pub utf16_scalar: Option<char>,
    /// Unsigned LEB128 value and consumed byte count.
    pub uleb128: Option<(u64, usize)>,
    /// Signed LEB128 value and consumed byte count.
    pub sleb128: Option<(i64, usize)>,
    /// 32-bit Unix epoch seconds formatted as UTC ISO-8601.
    pub unix_time32: Option<String>,
    /// 64-bit Unix epoch seconds formatted as UTC ISO-8601.
    pub unix_time64: Option<String>,
    /// 64-bit Unix epoch milliseconds formatted as UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SS.mmmZ`).
    pub unix_time_ms: Option<String>,
    /// 64-bit Windows FILETIME (100 ns ticks since 1601-01-01) formatted as UTC ISO-8601.
    pub filetime: Option<String>,
    /// MS-DOS 16-bit time + 16-bit date formatted as `YYYY-MM-DD HH:MM:SS`.
    pub dos_datetime: Option<String>,
    /// 16-byte UUID/GUID formatted in canonical dashed lowercase form.
    pub uuid: Option<String>,
    /// 3-byte RGB color tuple `[r, g, b]`.
    pub rgb8: Option<[u8; 3]>,
    /// 4-byte RGBA color tuple `[r, g, b, a]`.
    pub rgba8: Option<[u8; 4]>,
}

/// Stateless decoder producing [`InspectorValues`] from a slice starting at the cursor.
pub struct DataInspector;

impl DataInspector {
    /// Decodes primitives from `bytes` using `endian`.
    pub fn decode(bytes: &[u8], endian: Endianness) -> InspectorValues {
        let u8_val = bytes.first().copied();
        let i8_val = u8_val.map(|b| b as i8);
        let binary_bits = u8_val.map(|b| format!("{b:08b}"));

        let b2: Option<[u8; 2]> = bytes.get(..2).and_then(|s| s.try_into().ok());
        let b3: Option<[u8; 3]> = bytes.get(..3).and_then(|s| s.try_into().ok());
        let b4: Option<[u8; 4]> = bytes.get(..4).and_then(|s| s.try_into().ok());
        let b8: Option<[u8; 8]> = bytes.get(..8).and_then(|s| s.try_into().ok());
        let b16: Option<[u8; 16]> = bytes.get(..16).and_then(|s| s.try_into().ok());

        let (u16_val, i16_val, f16_val) = match b2 {
            Some(arr) => {
                let u = match endian {
                    Endianness::Little => u16::from_le_bytes(arr),
                    Endianness::Big => u16::from_be_bytes(arr),
                };
                (Some(u), Some(u as i16), Some(f16_to_f32(u)))
            }
            None => (None, None, None),
        };

        let (u32_val, i32_val, f32_val) = match b4 {
            Some(arr) => {
                let u = match endian {
                    Endianness::Little => u32::from_le_bytes(arr),
                    Endianness::Big => u32::from_be_bytes(arr),
                };
                let f = match endian {
                    Endianness::Little => f32::from_le_bytes(arr),
                    Endianness::Big => f32::from_be_bytes(arr),
                };
                (Some(u), Some(u as i32), Some(f))
            }
            None => (None, None, None),
        };

        let (u64_val, i64_val, f64_val) = match b8 {
            Some(arr) => {
                let u = match endian {
                    Endianness::Little => u64::from_le_bytes(arr),
                    Endianness::Big => u64::from_be_bytes(arr),
                };
                let f = match endian {
                    Endianness::Little => f64::from_le_bytes(arr),
                    Endianness::Big => f64::from_be_bytes(arr),
                };
                (Some(u), Some(u as i64), Some(f))
            }
            None => (None, None, None),
        };

        let utf8_char = decode_first_utf8_char(bytes);
        let (utf16_char, utf16_scalar) = decode_first_utf16(bytes, endian);
        let uleb128 = decode_uleb128(bytes);
        let sleb128 = decode_sleb128(bytes);
        let unix_time32 = u32_val.and_then(|s| format_unix_seconds(s as i64));
        let unix_time64 = i64_val.and_then(format_unix_seconds);
        let unix_time_ms = i64_val.and_then(format_unix_millis);
        let filetime = u64_val.and_then(format_filetime);
        let dos_datetime = b4.and_then(|arr| decode_dos_datetime(arr, endian));
        let uuid = b16.map(|arr| format_uuid(arr, endian));
        let rgb8 = b3;
        let rgba8 = b4;

        InspectorValues {
            binary_bits,
            u8_val,
            i8_val,
            u16_val,
            i16_val,
            u32_val,
            i32_val,
            u64_val,
            i64_val,
            f16_val,
            f32_val,
            f64_val,
            utf8_char,
            utf16_char,
            utf16_scalar,
            uleb128,
            sleb128,
            unix_time32,
            unix_time64,
            unix_time_ms,
            filetime,
            dos_datetime,
            uuid,
            rgb8,
            rgba8,
        }
    }

    /// Encodes a user-edited string for `field` into raw bytes respecting `endian`.
    pub fn encode(
        field: InspectorField,
        input: &str,
        endian: Endianness,
    ) -> Result<Vec<u8>, CoreError> {
        let trimmed = input.trim();
        match field {
            InspectorField::Utf8 => {
                if input.is_empty() {
                    return Err(CoreError::InvalidInspectorValue(
                        "UTF-8 input must not be empty".to_owned(),
                    ));
                }
                Ok(input.as_bytes().to_vec())
            }
            InspectorField::Utf16 => {
                if input.is_empty() {
                    return Err(CoreError::InvalidInspectorValue(
                        "UTF-16 input must not be empty".to_owned(),
                    ));
                }
                let mut out = Vec::with_capacity(input.len() * 2);
                for unit in input.encode_utf16() {
                    match endian {
                        Endianness::Little => out.extend_from_slice(&unit.to_le_bytes()),
                        Endianness::Big => out.extend_from_slice(&unit.to_be_bytes()),
                    }
                }
                Ok(out)
            }
            InspectorField::F16 => {
                let v: f32 = trimmed
                    .parse()
                    .map_err(|e| CoreError::InvalidInspectorValue(format!("f16: {e}")))?;
                let bits = f32_to_f16(v);
                Ok(encode_u16(bits, endian))
            }
            InspectorField::F32 => {
                let v: f32 = trimmed
                    .parse()
                    .map_err(|e| CoreError::InvalidInspectorValue(format!("f32: {e}")))?;
                Ok(match endian {
                    Endianness::Little => v.to_le_bytes().to_vec(),
                    Endianness::Big => v.to_be_bytes().to_vec(),
                })
            }
            InspectorField::F64 => {
                let v: f64 = trimmed
                    .parse()
                    .map_err(|e| CoreError::InvalidInspectorValue(format!("f64: {e}")))?;
                Ok(match endian {
                    Endianness::Little => v.to_le_bytes().to_vec(),
                    Endianness::Big => v.to_be_bytes().to_vec(),
                })
            }
            InspectorField::U8 => parse_u128_expr(trimmed)
                .and_then(|v| u8::try_from(v).map_err(|e| e.to_string()))
                .map(|v| vec![v])
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::U16 => parse_u128_expr(trimmed)
                .and_then(|v| u16::try_from(v).map_err(|e| e.to_string()))
                .map(|v| encode_u16(v, endian))
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::U32 => parse_u128_expr(trimmed)
                .and_then(|v| u32::try_from(v).map_err(|e| e.to_string()))
                .map(|v| encode_u32(v, endian))
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::U64 => parse_u128_expr(trimmed)
                .and_then(|v| u64::try_from(v).map_err(|e| e.to_string()))
                .map(|v| encode_u64(v, endian))
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::I8 => parse_i128_expr(trimmed)
                .and_then(|v| i8::try_from(v).map_err(|e| e.to_string()))
                .map(|v| vec![v as u8])
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::I16 => parse_i128_expr(trimmed)
                .and_then(|v| i16::try_from(v).map_err(|e| e.to_string()))
                .map(|v| encode_u16(v as u16, endian))
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::I32 => parse_i128_expr(trimmed)
                .and_then(|v| i32::try_from(v).map_err(|e| e.to_string()))
                .map(|v| encode_u32(v as u32, endian))
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::I64 => parse_i128_expr(trimmed)
                .and_then(|v| i64::try_from(v).map_err(|e| e.to_string()))
                .map(|v| encode_u64(v as u64, endian))
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::Uleb128 => parse_u128_expr(trimmed)
                .and_then(|v| u64::try_from(v).map_err(|e| e.to_string()))
                .map(encode_uleb128)
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::Sleb128 => parse_i128_expr(trimmed)
                .and_then(|v| i64::try_from(v).map_err(|e| e.to_string()))
                .map(encode_sleb128)
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::UnixTime32 => parse_unix_time32(trimmed)
                .map(|v| encode_u32(v, endian))
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::UnixTime64 => parse_unix_time64(trimmed)
                .map(|v| encode_u64(v as u64, endian))
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::UnixTimeMs => parse_unix_time_ms(trimmed)
                .map(|v| encode_u64(v as u64, endian))
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::FileTime => parse_filetime(trimmed)
                .map(|v| encode_u64(v, endian))
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::DosDateTime => parse_dos_datetime(trimmed, endian)
                .map(|arr| arr.to_vec())
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::Uuid => parse_uuid(trimmed, endian)
                .map(|arr| arr.to_vec())
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::Rgb8 => parse_rgb8(trimmed)
                .map(|arr| arr.to_vec())
                .map_err(CoreError::InvalidInspectorValue),
            InspectorField::Rgba8 => parse_rgba8(trimmed)
                .map(|arr| arr.to_vec())
                .map_err(CoreError::InvalidInspectorValue),
        }
    }
}

fn encode_u16(v: u16, endian: Endianness) -> Vec<u8> {
    match endian {
        Endianness::Little => v.to_le_bytes().to_vec(),
        Endianness::Big => v.to_be_bytes().to_vec(),
    }
}

fn encode_u32(v: u32, endian: Endianness) -> Vec<u8> {
    match endian {
        Endianness::Little => v.to_le_bytes().to_vec(),
        Endianness::Big => v.to_be_bytes().to_vec(),
    }
}

fn encode_u64(v: u64, endian: Endianness) -> Vec<u8> {
    match endian {
        Endianness::Little => v.to_le_bytes().to_vec(),
        Endianness::Big => v.to_be_bytes().to_vec(),
    }
}

/// Converts IEEE-754 binary16 bits into `f32`.
pub fn f16_to_f32(bits: u16) -> f32 {
    let sign = ((bits >> 15) as u32) << 31;
    let exp = ((bits >> 10) & 0x1F) as u32;
    let mut mant = (bits & 0x03FF) as u32;

    if exp == 0 {
        if mant == 0 {
            return f32::from_bits(sign);
        }
        let mut f_exp = 127u32 - 14;
        while (mant & 0x0400) == 0 {
            mant <<= 1;
            f_exp -= 1;
        }
        mant &= 0x03FF;
        return f32::from_bits(sign | (f_exp << 23) | (mant << 13));
    }

    if exp == 0x1F {
        if mant == 0 {
            return f32::from_bits(sign | 0x7F80_0000);
        }
        return f32::from_bits(sign | 0x7FC0_0000 | (mant << 13));
    }

    let f_exp = exp + (127 - 15);
    f32::from_bits(sign | (f_exp << 23) | (mant << 13))
}

/// Converts `f32` to IEEE-754 binary16 bits using round-to-nearest-even.
pub fn f32_to_f16(val: f32) -> u16 {
    let b = val.to_bits();
    let sign = ((b >> 16) & 0x8000) as u16;
    let exp = ((b >> 23) & 0xFF) as i32;
    let mant = b & 0x007F_FFFF;

    if exp == 0xFF {
        if mant == 0 {
            return sign | 0x7C00;
        }
        return sign | 0x7E00 | ((mant >> 13) as u16);
    }

    let unbiased = exp - 127;
    if unbiased > 15 {
        return sign | 0x7C00;
    }

    if unbiased >= -14 {
        let h_exp = (unbiased + 15) as u32;
        let rem = mant & 0x1FFF;
        let mut h_mant = mant >> 13;
        if rem > 0x1000 || (rem == 0x1000 && (h_mant & 1) != 0) {
            h_mant += 1;
        }
        let combined = (h_exp << 10) + h_mant;
        if combined >= 0x7C00 {
            return sign | 0x7C00;
        }
        return sign | (combined as u16);
    }

    if unbiased >= -25 {
        let m = 0x0080_0000 | mant;
        let shift = (-1 - unbiased) as u32;
        let mask = (1u32 << shift) - 1;
        let half = 1u32 << (shift - 1);
        let rem = m & mask;
        let mut h_mant = m >> shift;
        if rem > half || (rem == half && (h_mant & 1) != 0) {
            h_mant += 1;
        }
        return sign | (h_mant as u16);
    }

    sign
}

fn decode_uleb128(bytes: &[u8]) -> Option<(u64, usize)> {
    let mut val = 0u64;
    for (idx, &b) in bytes.iter().take(10).enumerate() {
        if idx == 9 && (b & 0x7E) != 0 {
            return None;
        }
        val |= ((b & 0x7F) as u64) << (idx * 7);
        if (b & 0x80) == 0 {
            return Some((val, idx + 1));
        }
    }
    None
}

fn encode_uleb128(mut v: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    loop {
        let byte = (v & 0x7F) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    out
}

fn decode_sleb128(bytes: &[u8]) -> Option<(i64, usize)> {
    let mut val = 0u64;
    for (idx, &b) in bytes.iter().take(10).enumerate() {
        if idx == 9 {
            if (b & 0x80) != 0 || (b != 0x00 && b != 0x7F) {
                return None;
            }
            val |= ((b & 0x01) as u64) << 63;
            return Some((val as i64, 10));
        }
        val |= ((b & 0x7F) as u64) << (idx * 7);
        if (b & 0x80) == 0 {
            let shift = (idx + 1) * 7;
            if shift < 64 && (b & 0x40) != 0 {
                val |= !0u64 << shift;
            }
            return Some((val as i64, idx + 1));
        }
    }
    None
}

fn encode_sleb128(mut v: i64) -> Vec<u8> {
    let mut out = Vec::with_capacity(10);
    loop {
        let byte = (v as u8) & 0x7F;
        v >>= 7;
        let sign_bit = (byte & 0x40) != 0;
        let done = (v == 0 && !sign_bit) || (v == -1 && sign_bit);
        if done {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    out
}

const FILETIME_EPOCH_DIFF_SECS: i64 = 11_644_473_600;
const SECS_PER_DAY: i64 = 86_400;

fn is_leap_year(year: i32) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i32, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's proleptic Gregorian days-since-1970-01-01 to `(year, month, day)`.
fn civil_from_days(z: i64) -> (i64, u8, u8) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m as u8, d as u8)
}

/// Howard Hinnant's proleptic Gregorian `(year, month, day)` to days since 1970-01-01.
fn days_from_civil(y: i32, m: u8, d: u8) -> i64 {
    let y = i64::from(y) - if m <= 2 { 1 } else { 0 };
    let m = i64::from(m);
    let d = i64::from(d);
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn format_utc_hms(secs: i64) -> Option<(i64, u8, u8, i64, i64, i64)> {
    let days = secs.div_euclid(SECS_PER_DAY);
    let rem = secs.rem_euclid(SECS_PER_DAY);
    let (year, month, day) = civil_from_days(days);
    if !(0..=9999).contains(&year) {
        return None;
    }
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;
    Some((year, month, day, hour, min, sec))
}

fn format_unix_seconds(secs: i64) -> Option<String> {
    let (year, month, day, hour, min, sec) = format_utc_hms(secs)?;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z"
    ))
}

fn format_unix_millis(ms: i64) -> Option<String> {
    let secs = ms.div_euclid(1000);
    let rem_ms = ms.rem_euclid(1000);
    let (year, month, day, hour, min, sec) = format_utc_hms(secs)?;
    Some(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}.{rem_ms:03}Z"
    ))
}

fn format_filetime(ticks: u64) -> Option<String> {
    let secs_since_1601 = i64::try_from(ticks / 10_000_000).ok()?;
    let unix_secs = secs_since_1601.checked_sub(FILETIME_EPOCH_DIFF_SECS)?;
    let days = unix_secs.div_euclid(SECS_PER_DAY);
    let (year, _, _) = civil_from_days(days);
    if !(1601..=9999).contains(&year) {
        return None;
    }
    format_unix_seconds(unix_secs)
}

struct IsoUtcComponents {
    year: i32,
    month: u8,
    day: u8,
    hour: u8,
    min: u8,
    sec: u8,
    millis: u16,
}

fn parse_iso_utc_components(raw: &str, allow_fraction: bool) -> Result<IsoUtcComponents, String> {
    let s = raw
        .trim()
        .strip_suffix('Z')
        .or_else(|| raw.trim().strip_suffix('z'))
        .unwrap_or(raw.trim());
    let (date_part, time_part) = s
        .split_once('T')
        .or_else(|| s.split_once('t'))
        .or_else(|| s.split_once(' '))
        .ok_or_else(|| "expected YYYY-MM-DDTHH:MM:SSZ".to_owned())?;

    let mut d_parts = date_part.split('-');
    let year: i32 = d_parts
        .next()
        .and_then(|p| {
            if p.len() == 4 && p.bytes().all(|b| b.is_ascii_digit()) {
                p.parse().ok()
            } else {
                None
            }
        })
        .ok_or_else(|| "invalid 4-digit year".to_owned())?;
    let month: u8 = d_parts
        .next()
        .and_then(|p| {
            if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                p.parse().ok()
            } else {
                None
            }
        })
        .ok_or_else(|| "invalid month".to_owned())?;
    let day: u8 = d_parts
        .next()
        .and_then(|p| {
            if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) {
                p.parse().ok()
            } else {
                None
            }
        })
        .ok_or_else(|| "invalid day".to_owned())?;
    if d_parts.next().is_some() {
        return Err("unexpected extra date component".to_owned());
    }
    if !(1..=12).contains(&month) {
        return Err("month out of range 1..=12".to_owned());
    }
    let max_day = days_in_month(year, month);
    if !(1..=max_day).contains(&day) {
        return Err(format!("day out of range 1..={max_day}"));
    }

    let mut t_parts = time_part.split(':');
    let hour: u8 = t_parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| "invalid hour".to_owned())?;
    let min: u8 = t_parts
        .next()
        .and_then(|p| p.parse().ok())
        .ok_or_else(|| "invalid minute".to_owned())?;
    let sec_part = t_parts.next().ok_or_else(|| "invalid second".to_owned())?;
    let (sec_str, millis) = if allow_fraction {
        if let Some((s_part, frac)) = sec_part.split_once('.') {
            if frac.is_empty() || frac.len() > 3 || !frac.bytes().all(|b| b.is_ascii_digit()) {
                return Err("expected 1 to 3 millisecond digits".to_owned());
            }
            let raw_ms: u16 = frac
                .parse()
                .map_err(|_| "invalid millisecond fraction".to_owned())?;
            let scaled_ms = match frac.len() {
                1 => raw_ms * 100,
                2 => raw_ms * 10,
                _ => raw_ms,
            };
            (s_part, scaled_ms)
        } else {
            (sec_part, 0)
        }
    } else {
        (sec_part, 0)
    };
    let sec: u8 = sec_str.parse().map_err(|_| "invalid second".to_owned())?;
    if t_parts.next().is_some() {
        return Err("unexpected extra time component".to_owned());
    }
    if hour > 23 || min > 59 || sec > 59 {
        return Err("time component out of range".to_owned());
    }

    Ok(IsoUtcComponents {
        year,
        month,
        day,
        hour,
        min,
        sec,
        millis,
    })
}

fn parse_iso_utc_seconds(raw: &str) -> Result<i64, String> {
    let dt = parse_iso_utc_components(raw, false)?;
    let days = days_from_civil(dt.year, dt.month, dt.day);
    Ok(
        days * SECS_PER_DAY
            + i64::from(dt.hour) * 3600
            + i64::from(dt.min) * 60
            + i64::from(dt.sec),
    )
}

fn parse_iso_utc_millis(raw: &str) -> Result<i64, String> {
    let dt = parse_iso_utc_components(raw, true)?;
    let days = days_from_civil(dt.year, dt.month, dt.day);
    let secs = days * SECS_PER_DAY
        + i64::from(dt.hour) * 3600
        + i64::from(dt.min) * 60
        + i64::from(dt.sec);
    secs.checked_mul(1000)
        .and_then(|ms| ms.checked_add(i64::from(dt.millis)))
        .ok_or_else(|| "timestamp milliseconds overflow".to_owned())
}

fn parse_unix_time32(raw: &str) -> Result<u32, String> {
    if raw.contains('-') && raw.contains(':') {
        let secs = parse_iso_utc_seconds(raw)?;
        u32::try_from(secs).map_err(|_| "timestamp outside Unix32 range".to_owned())
    } else {
        let v = parse_u128_expr(raw)?;
        u32::try_from(v).map_err(|e| e.to_string())
    }
}

fn parse_unix_time64(raw: &str) -> Result<i64, String> {
    if raw.contains('-') && raw.contains(':') {
        parse_iso_utc_seconds(raw)
    } else {
        let v = parse_i128_expr(raw)?;
        i64::try_from(v).map_err(|e| e.to_string())
    }
}

fn parse_unix_time_ms(raw: &str) -> Result<i64, String> {
    if raw.contains('-') && raw.contains(':') {
        parse_iso_utc_millis(raw)
    } else {
        let v = parse_i128_expr(raw)?;
        i64::try_from(v).map_err(|e| e.to_string())
    }
}

fn parse_filetime(raw: &str) -> Result<u64, String> {
    if raw.contains('-') && raw.contains(':') {
        let unix_secs = parse_iso_utc_seconds(raw)?;
        let secs_1601 = unix_secs
            .checked_add(FILETIME_EPOCH_DIFF_SECS)
            .ok_or_else(|| "FILETIME overflow".to_owned())?;
        if secs_1601 < 0 {
            return Err("timestamp predates 1601-01-01".to_owned());
        }
        (secs_1601 as u64)
            .checked_mul(10_000_000)
            .ok_or_else(|| "FILETIME ticks overflow".to_owned())
    } else {
        let v = parse_u128_expr(raw)?;
        u64::try_from(v).map_err(|e| e.to_string())
    }
}

fn decode_dos_datetime(bytes: [u8; 4], endian: Endianness) -> Option<String> {
    let time_u16 = match endian {
        Endianness::Little => u16::from_le_bytes([bytes[0], bytes[1]]),
        Endianness::Big => u16::from_be_bytes([bytes[0], bytes[1]]),
    };
    let date_u16 = match endian {
        Endianness::Little => u16::from_le_bytes([bytes[2], bytes[3]]),
        Endianness::Big => u16::from_be_bytes([bytes[2], bytes[3]]),
    };
    let sec2 = time_u16 & 0x1F;
    let min = (time_u16 >> 5) & 0x3F;
    let hour = (time_u16 >> 11) & 0x1F;
    let day = (date_u16 & 0x1F) as u8;
    let month = ((date_u16 >> 5) & 0x0F) as u8;
    let year = 1980 + ((date_u16 >> 9) & 0x7F) as i32;

    if sec2 > 29 || min > 59 || hour > 23 || !(1..=12).contains(&month) {
        return None;
    }
    let max_day = days_in_month(year, month);
    if !(1..=max_day).contains(&day) {
        return None;
    }
    Some(format!(
        "{year:04}-{month:02}-{day:02} {hour:02}:{min:02}:{:02}",
        sec2 * 2
    ))
}

fn parse_dos_datetime(raw: &str, endian: Endianness) -> Result<[u8; 4], String> {
    let dt = parse_iso_utc_components(raw, false)?;
    if !(1980..=2107).contains(&dt.year) {
        return Err("DOS year out of range 1980..=2107".to_owned());
    }
    let time_u16 =
        ((u16::from(dt.hour)) << 11) | ((u16::from(dt.min)) << 5) | u16::from(dt.sec / 2);
    let date_u16 =
        (((dt.year - 1980) as u16) << 9) | (u16::from(dt.month) << 5) | u16::from(dt.day);
    let (t, d) = match endian {
        Endianness::Little => (time_u16.to_le_bytes(), date_u16.to_le_bytes()),
        Endianness::Big => (time_u16.to_be_bytes(), date_u16.to_be_bytes()),
    };
    Ok([t[0], t[1], d[0], d[1]])
}

fn format_uuid(bytes: [u8; 16], endian: Endianness) -> String {
    let (d1, d2, d3) = match endian {
        Endianness::Big => (
            u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            u16::from_be_bytes([bytes[4], bytes[5]]),
            u16::from_be_bytes([bytes[6], bytes[7]]),
        ),
        Endianness::Little => (
            u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            u16::from_le_bytes([bytes[4], bytes[5]]),
            u16::from_le_bytes([bytes[6], bytes[7]]),
        ),
    };
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[8], bytes[9], bytes[10], bytes[11], bytes[12], bytes[13], bytes[14], bytes[15]
    )
}

fn parse_uuid(raw: &str, endian: Endianness) -> Result<[u8; 16], String> {
    let hex: String = raw
        .chars()
        .filter(|&c| c != '-' && c != '{' && c != '}')
        .collect();
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected 32 hex digits (xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx)".to_owned());
    }
    let d1 = u32::from_str_radix(&hex[0..8], 16).map_err(|e| e.to_string())?;
    let d2 = u16::from_str_radix(&hex[8..12], 16).map_err(|e| e.to_string())?;
    let d3 = u16::from_str_radix(&hex[12..16], 16).map_err(|e| e.to_string())?;
    let mut out = [0u8; 16];
    let (b1, b2, b3) = match endian {
        Endianness::Big => (d1.to_be_bytes(), d2.to_be_bytes(), d3.to_be_bytes()),
        Endianness::Little => (d1.to_le_bytes(), d2.to_le_bytes(), d3.to_le_bytes()),
    };
    out[0..4].copy_from_slice(&b1);
    out[4..6].copy_from_slice(&b2);
    out[6..8].copy_from_slice(&b3);
    for (i, slot) in out[8..16].iter_mut().enumerate() {
        let start = 16 + i * 2;
        *slot = u8::from_str_radix(&hex[start..start + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn parse_rgb_prefix(hex: &str) -> Result<[u8; 3], String> {
    Ok([
        u8::from_str_radix(&hex[0..2], 16).map_err(|e| e.to_string())?,
        u8::from_str_radix(&hex[2..4], 16).map_err(|e| e.to_string())?,
        u8::from_str_radix(&hex[4..6], 16).map_err(|e| e.to_string())?,
    ])
}

fn parse_rgb8(raw: &str) -> Result<[u8; 3], String> {
    let hex = raw.strip_prefix('#').unwrap_or(raw);
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) || hex.len() != 6 {
        return Err("expected #RRGGBB hex color".to_owned());
    }
    parse_rgb_prefix(hex)
}

fn parse_rgba8(raw: &str) -> Result<[u8; 4], String> {
    let hex = raw.strip_prefix('#').unwrap_or(raw);
    if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected #RRGGBBAA or #RRGGBB hex color".to_owned());
    }
    match hex.len() {
        6 => {
            let [r, g, b] = parse_rgb_prefix(hex)?;
            Ok([r, g, b, 0xFF])
        }
        8 => {
            let [r, g, b] = parse_rgb_prefix(hex)?;
            let a = u8::from_str_radix(&hex[6..8], 16).map_err(|e| e.to_string())?;
            Ok([r, g, b, a])
        }
        _ => Err("expected 6 or 8 hex digits for RGBA8".to_owned()),
    }
}

fn parse_u128_expr(raw: &str) -> Result<u128, String> {
    let clean: String = raw.chars().filter(|&c| c != '_').collect();
    if clean.is_empty() {
        return Err("empty integer value".to_owned());
    }
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u128::from_str_radix(hex, 16).map_err(|e| format!("invalid hex integer: {e}"))
    } else {
        clean
            .parse::<u128>()
            .map_err(|e| format!("invalid unsigned integer: {e}"))
    }
}

fn parse_i128_expr(raw: &str) -> Result<i128, String> {
    let clean: String = raw.chars().filter(|&c| c != '_').collect();
    if clean.is_empty() {
        return Err("empty integer value".to_owned());
    }
    let (neg, rest) = if let Some(s) = clean.strip_prefix('-') {
        (true, s)
    } else if let Some(s) = clean.strip_prefix('+') {
        (false, s)
    } else {
        (false, clean.as_str())
    };
    if let Some(hex) = rest.strip_prefix("0x").or_else(|| rest.strip_prefix("0X")) {
        let mag = u128::from_str_radix(hex, 16).map_err(|e| format!("invalid hex integer: {e}"))?;
        if neg {
            if mag == (i128::MAX as u128) + 1 {
                Ok(i128::MIN)
            } else {
                let s = i128::try_from(mag).map_err(|e| e.to_string())?;
                Ok(-s)
            }
        } else {
            i128::try_from(mag).map_err(|e| e.to_string())
        }
    } else {
        clean
            .parse::<i128>()
            .map_err(|e| format!("invalid signed integer: {e}"))
    }
}

fn decode_first_utf8_char(bytes: &[u8]) -> Option<char> {
    let slice = &bytes[..bytes.len().min(4)];
    if slice.is_empty() {
        return None;
    }
    match std::str::from_utf8(slice) {
        Ok(s) => s.chars().next(),
        Err(err) => {
            let valid_up_to = err.valid_up_to();
            if valid_up_to > 0 {
                std::str::from_utf8(&slice[..valid_up_to])
                    .ok()
                    .and_then(|s| s.chars().next())
            } else {
                None
            }
        }
    }
}

fn decode_first_utf16(bytes: &[u8], endian: Endianness) -> (Option<String>, Option<char>) {
    let Some(first_pair) = bytes.get(..2).and_then(|s| <[u8; 2]>::try_from(s).ok()) else {
        return (None, None);
    };
    let unit1 = match endian {
        Endianness::Little => u16::from_le_bytes(first_pair),
        Endianness::Big => u16::from_be_bytes(first_pair),
    };

    if (0xD800..=0xDBFF).contains(&unit1) {
        if let Some(second_pair) = bytes.get(2..4).and_then(|s| <[u8; 2]>::try_from(s).ok()) {
            let unit2 = match endian {
                Endianness::Little => u16::from_le_bytes(second_pair),
                Endianness::Big => u16::from_be_bytes(second_pair),
            };
            if let Some(Ok(ch)) = char::decode_utf16([unit1, unit2]).next() {
                return (Some(format_display_char(ch)), Some(ch));
            }
        }
        return (Some(format!("U+{unit1:04X} (high surrogate)")), None);
    }

    if let Some(Ok(ch)) = char::decode_utf16([unit1]).next() {
        (Some(format_display_char(ch)), Some(ch))
    } else {
        (Some(format!("U+{unit1:04X} (unpaired)")), None)
    }
}

/// Formats a scalar character cleanly for UI inspection (escaping control chars).
pub fn format_display_char(ch: char) -> String {
    if ch.is_control() {
        format!("'{}' (U+{:04X})", ch.escape_default(), ch as u32)
    } else {
        format!("'{ch}' (U+{:04X})", ch as u32)
    }
}
