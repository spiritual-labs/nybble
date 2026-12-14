use nybble_core::ByteSource;

pub(crate) fn read_bytes<const N: usize>(source: &dyn ByteSource, offset: u64) -> Option<[u8; N]> {
    let end = offset.checked_add(N as u64)?;
    if end > source.len() {
        return None;
    }
    let mut buf = [0u8; N];
    source.read_exact_at(offset, &mut buf).ok()?;
    Some(buf)
}

pub(crate) fn read_u16_le(source: &dyn ByteSource, offset: u64) -> Option<u16> {
    read_bytes::<2>(source, offset).map(u16::from_le_bytes)
}

pub(crate) fn read_u16_be(source: &dyn ByteSource, offset: u64) -> Option<u16> {
    read_bytes::<2>(source, offset).map(u16::from_be_bytes)
}

pub(crate) fn read_u32_le(source: &dyn ByteSource, offset: u64) -> Option<u32> {
    read_bytes::<4>(source, offset).map(u32::from_le_bytes)
}

pub(crate) fn read_u32_be(source: &dyn ByteSource, offset: u64) -> Option<u32> {
    read_bytes::<4>(source, offset).map(u32::from_be_bytes)
}

pub(crate) fn read_u64_le(source: &dyn ByteSource, offset: u64) -> Option<u64> {
    read_bytes::<8>(source, offset).map(u64::from_le_bytes)
}

pub(crate) fn read_u64_be(source: &dyn ByteSource, offset: u64) -> Option<u64> {
    read_bytes::<8>(source, offset).map(u64::from_be_bytes)
}

pub(crate) fn read_u16(source: &dyn ByteSource, offset: u64, is_le: bool) -> Option<u16> {
    if is_le {
        read_u16_le(source, offset)
    } else {
        read_u16_be(source, offset)
    }
}

pub(crate) fn read_u32(source: &dyn ByteSource, offset: u64, is_le: bool) -> Option<u32> {
    if is_le {
        read_u32_le(source, offset)
    } else {
        read_u32_be(source, offset)
    }
}

pub(crate) fn read_u64(source: &dyn ByteSource, offset: u64, is_le: bool) -> Option<u64> {
    if is_le {
        read_u64_le(source, offset)
    } else {
        read_u64_be(source, offset)
    }
}

pub(crate) fn read_vec_bounded(
    source: &dyn ByteSource,
    offset: u64,
    len: usize,
) -> Option<Vec<u8>> {
    if offset >= source.len() || len == 0 {
        return Some(Vec::new());
    }
    let avail = (source.len() - offset).min(len as u64) as usize;
    source.read_vec(offset, avail).ok()
}

pub(crate) fn read_cstr_bounded(
    source: &dyn ByteSource,
    offset: u64,
    max_len: usize,
) -> Option<String> {
    let raw = read_vec_bounded(source, offset, max_len)?;
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Some(String::from_utf8_lossy(&raw[..end]).into_owned())
}

pub(crate) fn format_ascii_fixed(bytes: &[u8]) -> String {
    let trimmed = bytes.split(|&b| b == 0).next().unwrap_or(bytes);
    trimmed
        .iter()
        .map(|&b| {
            if (0x20..=0x7E).contains(&b) {
                b as char
            } else {
                '.'
            }
        })
        .collect()
}
