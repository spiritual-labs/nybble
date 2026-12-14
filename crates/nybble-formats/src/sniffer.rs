use nybble_core::ByteSource;

use crate::reader::read_bytes;

const SNIFF_WINDOW: usize = 4096;
const PNG_MAGIC: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
const SQLITE_MAGIC: &[u8; 16] = b"SQLite format 3\0";

/// Known binary formats automatically detected or explicitly supported by `nybble-formats`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FormatKind {
    /// Portable Network Graphics image.
    Png,
    /// ZIP / ZIP64 archive.
    Zip,
    /// Windows Portable Executable (PE32 / PE32+).
    Pe,
    /// Executable and Linkable Format (ELF32 / ELF64).
    Elf,
    /// Apple Mach-O (Thin 32/64 or Universal Fat).
    MachO,
    /// SQLite 3 database file.
    Sqlite,
    /// ISO Base Media File Format (MP4 / QuickTime).
    Mp4,
    /// Portable Document Format (PDF).
    Pdf,
    /// RIFF WAVE audio container.
    Wav,
    /// WebAssembly binary module (`.wasm`).
    Wasm,
    /// Classic libpcap packet capture.
    Pcap,
    /// Next-generation PCAPNG packet capture.
    PcapNg,
    /// POSIX USTAR / GNU TAR archive.
    Tar,
    /// GZIP compressed stream container.
    Gzip,
    /// Zstandard compressed frame stream.
    Zstd,
    /// JPEG / JFIF / Exif image interchange stream.
    Jpeg,
    /// RIFF WebP image container.
    Webp,
    /// Graphics Interchange Format (GIF87a / GIF89a).
    Gif,
    /// Protocol Buffers wire-format stream (explicit override only; never auto-sniffed).
    Protobuf,
    /// Declarative TOML user schema match.
    Custom,
    /// Unrecognized raw binary stream.
    Unknown,
}

impl FormatKind {
    /// Human-readable short format label.
    pub fn display_name(self) -> &'static str {
        match self {
            Self::Png => "PNG",
            Self::Zip => "ZIP",
            Self::Pe => "PE",
            Self::Elf => "ELF",
            Self::MachO => "Mach-O",
            Self::Sqlite => "SQLite",
            Self::Mp4 => "MP4",
            Self::Pdf => "PDF",
            Self::Wav => "WAV",
            Self::Wasm => "WebAssembly",
            Self::Pcap => "PCAP",
            Self::PcapNg => "PCAPNG",
            Self::Tar => "TAR",
            Self::Gzip => "GZIP",
            Self::Zstd => "Zstandard",
            Self::Jpeg => "JPEG",
            Self::Webp => "WebP",
            Self::Gif => "GIF",
            Self::Protobuf => "Protobuf",
            Self::Custom => "Custom",
            Self::Unknown => "Raw",
        }
    }

    /// Lowercase machine-readable identifier for CLI `--format` and JSON output.
    pub fn cli_name(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Zip => "zip",
            Self::Pe => "pe",
            Self::Elf => "elf",
            Self::MachO => "macho",
            Self::Sqlite => "sqlite",
            Self::Mp4 => "mp4",
            Self::Pdf => "pdf",
            Self::Wav => "wav",
            Self::Wasm => "wasm",
            Self::Pcap => "pcap",
            Self::PcapNg => "pcapng",
            Self::Tar => "tar",
            Self::Gzip => "gzip",
            Self::Zstd => "zstd",
            Self::Jpeg => "jpeg",
            Self::Webp => "webp",
            Self::Gif => "gif",
            Self::Protobuf => "protobuf",
            Self::Custom => "custom",
            Self::Unknown => "unknown",
        }
    }

    /// Parses a case-insensitive CLI format identifier (supports common aliases).
    pub fn from_cli_name(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "png" => Some(Self::Png),
            "zip" => Some(Self::Zip),
            "pe" => Some(Self::Pe),
            "elf" => Some(Self::Elf),
            "macho" | "mach-o" => Some(Self::MachO),
            "sqlite" | "sqlite3" => Some(Self::Sqlite),
            "mp4" | "isobmff" => Some(Self::Mp4),
            "pdf" => Some(Self::Pdf),
            "wav" | "wave" => Some(Self::Wav),
            "wasm" | "webassembly" => Some(Self::Wasm),
            "pcap" => Some(Self::Pcap),
            "pcapng" => Some(Self::PcapNg),
            "tar" | "ustar" => Some(Self::Tar),
            "gzip" | "gz" => Some(Self::Gzip),
            "zstd" | "zst" => Some(Self::Zstd),
            "jpeg" | "jpg" => Some(Self::Jpeg),
            "webp" => Some(Self::Webp),
            "gif" => Some(Self::Gif),
            "protobuf" | "proto" | "pb" => Some(Self::Protobuf),
            _ => None,
        }
    }

    /// Lists all supported `--format` identifiers for help and error messages.
    pub fn supported_cli_names() -> &'static str {
        "png, zip, pe, elf, macho, sqlite, mp4, pdf, wav, wasm, pcap, pcapng, tar, gzip, zstd, jpeg, webp, gif, protobuf"
    }
}

/// Identifies a format solely from an in-memory header slice (up to 4 KB).
pub fn sniff_header(header: &[u8]) -> FormatKind {
    if header.len() >= 8 && header[..8] == PNG_MAGIC {
        return FormatKind::Png;
    }

    if header.len() >= 16 && &header[..16] == SQLITE_MAGIC {
        return FormatKind::Sqlite;
    }

    if header.len() >= 4 {
        if header[..4] == [0x7F, b'E', b'L', b'F'] {
            return FormatKind::Elf;
        }

        // ZIP signatures: local file header, empty archive EOCD, or ZIP64 EOCD
        if header[..4] == [0x50, 0x4B, 0x03, 0x04]
            || header[..4] == [0x50, 0x4B, 0x05, 0x06]
            || header[..4] == [0x50, 0x4B, 0x06, 0x06]
        {
            return FormatKind::Zip;
        }

        // Mach-O thin 32/64 (BE and LE)
        let magic_be = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        match magic_be {
            0xFEED_FACE | 0xCEFA_EDFE | 0xFEED_FACF | 0xCFFA_EDFE => {
                return FormatKind::MachO;
            }
            // Universal Fat Mach-O shares 0xCAFEBABE with Java .class; require plausible nfat_arch.
            0xCAFE_BABE | 0xCAFE_BABF if header.len() >= 8 => {
                let nfat = u32::from_be_bytes([header[4], header[5], header[6], header[7]]);
                if (1..=40).contains(&nfat) {
                    return FormatKind::MachO;
                }
            }
            _ => {}
        }
    }

    // WebAssembly binary module (`\0asm` + version 1)
    if header.len() >= 8
        && &header[..4] == b"\0asm"
        && u32::from_le_bytes([header[4], header[5], header[6], header[7]]) == 1
    {
        return FormatKind::Wasm;
    }

    // PCAPNG Section Header Block (`0x0A0D0D0A` + byte-order magic at +8)
    if header.len() >= 12
        && header[..4] == [0x0A, 0x0D, 0x0D, 0x0A]
        && (header[8..12] == [0x4D, 0x3C, 0x2B, 0x1A] || header[8..12] == [0x1A, 0x2B, 0x3C, 0x4D])
    {
        return FormatKind::PcapNg;
    }

    // Classic libpcap (LE/BE, microseconds or nanoseconds; require full 24-byte global header)
    if header.len() >= 24
        && matches!(
            &header[..4],
            [0xD4, 0xC3, 0xB2, 0xA1]
                | [0xA1, 0xB2, 0xC3, 0xD4]
                | [0x4D, 0x3C, 0xB2, 0xA1]
                | [0xA1, 0xB2, 0x3C, 0x4D]
        )
    {
        return FormatKind::Pcap;
    }

    // GZIP (RFC 1952: ID1=1F, ID2=8B, CM=08)
    if header.len() >= 10 && header[0] == 0x1F && header[1] == 0x8B && header[2] == 0x08 {
        return FormatKind::Gzip;
    }

    // Zstandard frame (0xFD2FB528) or skippable frame (0x184D2A50..=0x184D2A5F)
    if header.len() >= 4
        && (header[..4] == [0x28, 0xB5, 0x2F, 0xFD]
            || (header.len() >= 8
                && (u32::from_le_bytes([header[0], header[1], header[2], header[3]])
                    & 0xFFFF_FFF0)
                    == 0x184D_2A50))
    {
        return FormatKind::Zstd;
    }

    // JPEG SOI + marker prefix
    if header.len() >= 3 && header[0] == 0xFF && header[1] == 0xD8 && header[2] == 0xFF {
        return FormatKind::Jpeg;
    }

    // GIF87a / GIF89a
    if header.len() >= 6 && (&header[..6] == b"GIF87a" || &header[..6] == b"GIF89a") {
        return FormatKind::Gif;
    }

    // RIFF containers (WAVE / WEBP)
    if header.len() >= 12 && &header[..4] == b"RIFF" {
        if &header[8..12] == b"WAVE" {
            return FormatKind::Wav;
        }
        if &header[8..12] == b"WEBP" {
            return FormatKind::Webp;
        }
    }

    // MP4 / ISOBMFF (`ftyp` box)
    if header.len() >= 12 && &header[4..8] == b"ftyp" {
        let size32 = u32::from_be_bytes([header[0], header[1], header[2], header[3]]);
        if size32 == 0 || size32 >= 8 || (size32 == 1 && header.len() >= 16) {
            return FormatKind::Mp4;
        }
    }

    // PE: DOS MZ header + `PE\0\0` signature at e_lfanew
    if header.len() >= 64 && &header[..2] == b"MZ" {
        let e_lfanew =
            u32::from_le_bytes([header[60], header[61], header[62], header[63]]) as usize;
        if let Some(sig_end) = e_lfanew.checked_add(4)
            && sig_end <= header.len()
            && &header[e_lfanew..sig_end] == b"PE\0\0"
        {
            return FormatKind::Pe;
        }
    }

    // PDF: `%PDF-X.Y` within first 1024 bytes
    let pdf_scan = &header[..header.len().min(1024)];
    if pdf_scan.windows(8).any(|w| {
        &w[..5] == b"%PDF-" && w[5].is_ascii_digit() && w[6] == b'.' && w[7].is_ascii_digit()
    }) {
        return FormatKind::Pdf;
    }

    // POSIX USTAR / GNU TAR (`ustar` at offset 257 with valid header checksum)
    if header.len() >= 512
        && (&header[257..263] == b"ustar\0" || &header[257..263] == b"ustar ")
        && tar_header_checksum_valid(&header[..512])
    {
        return FormatKind::Tar;
    }

    FormatKind::Unknown
}

pub(crate) fn tar_header_checksum_valid(block: &[u8]) -> bool {
    if block.len() < 512 {
        return false;
    }
    let Some(stored) = parse_tar_octal(&block[148..156]) else {
        return false;
    };
    let mut unsigned_sum: u64 = 0;
    let mut signed_sum: i64 = 0;
    for (idx, &byte) in block[..512].iter().enumerate() {
        let eff = if (148..156).contains(&idx) {
            b' '
        } else {
            byte
        };
        unsigned_sum += eff as u64;
        signed_sum += (eff as i8) as i64;
    }
    stored == unsigned_sum || (signed_sum >= 0 && stored == signed_sum as u64)
}

fn parse_tar_octal(field: &[u8]) -> Option<u64> {
    let trimmed = field
        .iter()
        .copied()
        .skip_while(|&b| b == b' ')
        .take_while(|&b| b != 0 && b != b' ')
        .collect::<Vec<_>>();
    if trimmed.is_empty() {
        return None;
    }
    let mut acc = 0u64;
    for b in trimmed {
        if !(b'0'..=b'7').contains(&b) {
            return None;
        }
        acc = acc.checked_mul(8)?.checked_add((b - b'0') as u64)?;
    }
    Some(acc)
}

/// Identifies the binary format of `source` by reading at most the first 4 KB
/// (plus one bounded 4-byte `e_lfanew` probe for PE files whose stub exceeds 4 KB).
pub fn sniff(source: &dyn ByteSource) -> FormatKind {
    let Ok(header) = source.read_vec(0, SNIFF_WINDOW) else {
        return FormatKind::Unknown;
    };

    let detected = sniff_header(&header);
    if detected != FormatKind::Unknown {
        // Verify Fat Mach-O actually has room for its arch table
        if detected == FormatKind::MachO
            && header.len() >= 8
            && matches!(
                u32::from_be_bytes([header[0], header[1], header[2], header[3]]),
                0xCAFE_BABE | 0xCAFE_BABF
            )
        {
            let nfat = u32::from_be_bytes([header[4], header[5], header[6], header[7]]) as u64;
            let entry_size = if header[3] == 0xBF { 32u64 } else { 20u64 };
            let min_size = 8u64.saturating_add(nfat.saturating_mul(entry_size));
            if min_size > source.len() {
                return FormatKind::Unknown;
            }
        }
        return detected;
    }

    // Check PE signature if `e_lfanew` points beyond the initial 4 KB sniff window
    if header.len() >= 64 && &header[..2] == b"MZ" {
        let e_lfanew = u32::from_le_bytes([header[60], header[61], header[62], header[63]]) as u64;
        if e_lfanew >= SNIFF_WINDOW as u64
            && read_bytes::<4>(source, e_lfanew).is_some_and(|sig| &sig == b"PE\0\0")
        {
            return FormatKind::Pe;
        }
    }

    FormatKind::Unknown
}
