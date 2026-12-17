# Changelog

All notable changes to **Nybble** are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed
- Linux `.tar.gz` and `.AppImage` release binaries required glibc 2.43 because they were built on the newest Ubuntu runner, so they failed to start on most distributions (`version 'GLIBC_2.43' not found`). Linux releases are now linked against a glibc 2.28 baseline with `cargo-zigbuild`; CI rejects any build that needs a newer glibc and smoke-tests the bundle on AlmaLinux 8.
- `nybble import-ksy` and the GUI's **Import .ksy...** no longer crash on a backslash escape followed by a non-ASCII character. YAML `\u`/`\U` and control escapes (`\e`, `\a`, `\N`, ...) are now decoded instead of keeping the escaped letter (`"caf\u00e9"` used to import as `cafu00e9`), and malformed `\u`/`\U` escapes are reported as errors.
- The AUR `nybble-bin` package now depends on `libxkbcommon-x11`, which the GUI needs under X11.
- `LICENSE-MIT` contained a duplicated word; it now matches the standard MIT license text.
- The `cargo-fuzz` crates build again, and a new `fuzz_ksy` target covers the `.ksy` importer.

### Changed
- CI checks the minimum supported Rust version (1.92), builds release artifacts without a dependency cache, and no longer persists checkout credentials.

## [0.9.0] - 2026-12-14

### Added
- **Core Binary Engine (`nybble-core`)**:
  - 64-bit `ByteSource` + 64 KiB LRU `PagedFile` reader enabling sub-millisecond startup on 10–50+ GiB files.
  - Append-only `PieceTable` with unlimited (or profile-capped) undo/redo, dirty-byte tracking, zero-copy `DocumentSnapshot`s, and atomic/in-place saving (`SaveStrategy`).
  - Streaming SIMD byte search (`memchr::memmem`), wildcard nibble patterns (`89 50 ?? 47`), UTF-8/UTF-16 (LE/BE) text search, typed integer/float search (`u16`–`f64`), linear-time Thompson-NFA/PikeVM regular expressions (`\xHH`, classes, lazy/greedy quantifiers, `(?i)`/`(?s)`), and ASCII/UTF-16 string extraction.
  - Multi-format clipboard copy (`RawHex`, `SpacedHex`, `CArray`, `RustArray`, `AsciiText`, `PythonBytes`, `GoSlice`, `Base64`, `IntelHex`, `SRecord`, `xxd`-style `HexDump`, `MarkdownTable`), auto-detecting smart paste, and cancellable streaming `write_hex_dump_cancellable`.
  - Fill/Insert Block and bitwise/arithmetic transforms (`XOR`, `AND`, `OR`, `NOT`, shifts, rotates, byte swaps, add), plus whole-file & selection hashes (`CRC-32`, `CRC-32C`, `CRC-16`, `CRC-64-XZ`, custom CRC polynomials, `Adler-32`, `MD5`, `SHA-1`, `SHA-256`, `SHA-512`, pure-Rust `BLAKE3`, Shannon entropy, and 256-bin histogram).
  - Structural & aligned binary diffing and BPS / IPS / Unified-Hex (`.hexpatch`) patch export and undoable apply.
- **Zero-Config Format Parsing & Schemas (`nybble-formats`, `schemas/`)**:
  - 18 built-in lazy, depth-capped, panic-free parsers: PNG, ZIP/ZIP64, PE, ELF, Mach-O, SQLite, MP4/ISOBMFF, PDF, WAV/RIFF, WebAssembly, PCAP/PCAPNG, TAR, GZIP, Zstandard, JPEG, WebP, GIF, and explicit Protobuf wire-format decoding.
  - Non-Turing-complete declarative `.toml` schema engine supporting magic rules, extension fallbacks, bitfields, enums, checksum verification (`crc32`, `crc32c`, `adler32`), two-way tree editing, and C struct / Rust `#[repr(C, packed)]` / CSV layout export.
  - Offline Kaitai Struct (`.ksy`) → Nybble `.toml` transpiler (`import_ksy_file`, `nybble import-ksy`, GUI Schema Manager `Import .ksy...`).
  - Pre-save container/schema integrity scanner and one-click repair checklist (`PNG`, `PE`, `WAV`, `TAR`, and TOML `verify` checksums).
  - 11 bundled declarative schemas: `bmp`, `dds`, `flac`, `ico`, `mbr`, `midi`, `nes`, `ogg`, `qoi`, `tga`, `uf2`.
- **Desktop GUI & Scriptable CLI (`nybble-app`)**:
  - CPU-only Iced 0.14 (`tiny-skia`) UI with custom RGBA8 Noto Sans Mono glyph-atlas grid, `1x`/`2x` HiDPI scaling, `Normal`/`Medium`/`Large` zoom (`Cmd/Ctrl+=`/`-`/`0`), `1/2/4/8`-byte grouping, virtual base address (`@base`), Dark/Light/High-Contrast themes, and selectable ASCII/Latin-1/UTF-16LE/UTF-16BE/EBCDIC text panes.
  - Multi-file tabs (`Cmd/Ctrl+N`/`O`/`T`/`W`), `.nybble-workspace.toml` sessions, opt-in `Restore Last Session`, `Revert to Saved`, Split View, Overview Minimap, Side-by-Side Diff & Hunk Drawer with selective merge, User Schema Manager, Live Watch Mode (`--watch`) with build deltas, Settings modal (`Cmd/Ctrl+,`) with `Low`/`Balanced`/`High` Memory Budgets, Command Palette (`Cmd/Ctrl+K`), Jump Back/Forward history (`Cmd/Ctrl+[`/`]`), Select Block (`Cmd/Ctrl+E`), GoTo range expressions, and Follow Pointer.
  - Headless scriptable CLI: `inspect`, `diff`, `patch`, `hash`, `search` (including `--regex`), `dump` (`xxd` & `--markdown`), `strings`, `slice`, `split`, `concat`, `import-ksy`, `validate-schema`, `--headless-check`, and `--benchmark`.
- **Packaging & CI**:
  - Cross-platform GitHub Actions CI & release pipelines for macOS Universal (`.app`/`.dmg`/`.tar.gz`), Linux `x86_64` (`.AppImage`/`.tar.gz`), and Windows `x86_64` (`.msi`/`.zip`), plus package manager manifest generators (Homebrew, WinGet, Scoop, AUR, Flathub) and `cargo-fuzz` targets.

[Unreleased]: https://github.com/spiritual-labs/nybble/compare/v0.9.0...HEAD
[0.9.0]: https://github.com/spiritual-labs/nybble/releases/tag/v0.9.0
