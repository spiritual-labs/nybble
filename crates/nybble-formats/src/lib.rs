#![forbid(unsafe_code)]
#![warn(clippy::all)]

//! Zero-config binary format sniffer, built-in lazy parsers, and declarative
//! TOML format schemas.
//!
//! Built-in parsers:
//! - **PNG** (signature + chunk tree + lazy IHDR decode)
//! - **ZIP / ZIP64** (reverse EOCD scan + Central Directory + lazy Local File Headers)
//! - **PE** (DOS header + PE signature + COFF + Optional Header / Data Directories + Sections)
//! - **ELF** (ELF32/ELF64, LE/BE + Program Headers + Section Headers with `.shstrtab`)
//! - **Mach-O** (Thin 32/64 LE/BE + Universal/Fat slices + Load Commands + Segment Sections)
//! - **SQLite** (header + lazy page list + B-tree page header / cell pointer array)
//! - **MP4 / ISOBMFF** (lazy container boxes + `ftyp`/`mvhd`/`tkhd`/`mdhd` decode)
//! - **PDF** (header + reverse `startxref`/`%%EOF` + lazy xref & indirect object/stream)
//! - **WAV / RIFF** (RIFF header + `fmt ` + lazy `LIST`/`INFO` sub-chunks + `data`)
//! - **WebAssembly** (`.wasm` magic/version + lazy LEB128 section tree)
//! - **PCAP / PCAPNG** (libpcap global header + lazy packets; PCAPNG SHB/IDB/EPB blocks)
//! - **TAR / GZIP / Zstandard** (USTAR headers, RFC 1952 headers/trailers, Zstd frames & blocks)
//! - **JPEG / WebP / GIF** (SOF/APP markers, RIFF WebP chunks, GIF87a/89a descriptors & frames)
//! - **Protobuf** (explicit-only wire-format tag/varint/embedded-message decoder)

pub mod elf;
pub mod export;
pub mod gif;
pub mod gzip;
pub mod integrity;
pub mod jpeg;
pub mod ksy;
pub mod macho;
pub mod mp4;
pub mod parser;
pub mod pcap;
pub mod pdf;
pub mod pe;
pub mod png;
pub mod protobuf;
pub mod reader;
pub mod schema;
pub mod sniffer;
pub mod sqlite;
pub mod tar;
pub mod text;
pub mod wasm;
pub mod wav;
pub mod webp;
pub mod zip;
pub mod zstd;

pub use export::{LayoutExportFormat, export_layout, export_parsed_layout, export_schema};
pub use integrity::{
    IntegrityIssue, IntegrityReport, compute_pe_checksum, repair_integrity, scan_integrity,
    scan_integrity_issues,
};
pub use ksy::{KsyError, KsyImportReport, import_ksy_file, import_ksy_to_toml};
pub use parser::{ColorTag, NodeEditHint, ParseLimits, ParsedDocument, RegionSpan, StructureNode};
pub use schema::{
    SchemaEndian, SchemaError, SchemaRegistry, SchemaSpec, generate_starter_schema_toml,
};
pub use sniffer::{FormatKind, sniff, sniff_header};
pub use text::is_unsafe_text_char;
