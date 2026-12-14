# Nybble

[![CI](https://github.com/spiritual-labs/nybble/actions/workflows/ci.yml/badge.svg)](https://github.com/spiritual-labs/nybble/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/spiritual-labs/nybble)](https://github.com/spiritual-labs/nybble/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](LICENSE-MIT)

**Nybble** is a fast, lightweight, cross-platform hex editor written in Rust (`#![forbid(unsafe_code)]`) with zero-config automatic binary format parsing and no hard GPU dependency. Designed as a modern, open-source spiritual successor to HxD, it handles both quick 4 KB header tweaks and 50 GB disk images with instant startup.

## Architecture

| Crate | Purpose | License |
| :--- | :--- | :--- |
| [`nybble-core`](crates/nybble-core) | Piece table, 64 KiB LRU paged I/O, streaming SIMD / wildcard / UTF-16 / typed numeric / linear-time regex search & strings extractor, bitwise & fill transforms, BLAKE3 / SHA-512 / SHA-256 / SHA-1 / MD5 / custom CRC & 256-bin histogram stats, rich Data Inspector, multi-format copy & smart paste (`Hex`, `C`, `Rust`, `Python`, `Go`, `Base64`, `Intel HEX`, `S-Record`, `xxd` Hex Dump, Markdown table), binary diff & IPS/BPS/Unified-Hex patch engine | `MIT OR Apache-2.0` |
| [`nybble-formats`](crates/nybble-formats) | Magic-byte sniffer + lazy, depth-capped, panic-free parsers (PNG, ZIP/ZIP64, PE, ELF, Mach-O, SQLite, MP4, PDF, WAV, WebAssembly, PCAP/PCAPNG, TAR, GZIP, Zstd, JPEG, WebP, GIF + explicit Protobuf) + curated declarative TOML schemas (`qoi`, `bmp`, `ico`, `midi`, `ogg`, `nes`, `flac`, `dds`, `uf2`, `mbr`, `tga` with bitfields & checksum verify/repair) + offline Kaitai Struct (`.ksy`) → TOML importer + container/schema integrity repair + C struct / Rust `#[repr(C, packed)]` / CSV layout exporter + two-way tree editing + `cargo-fuzz` targets | `MIT OR Apache-2.0` |
| [`nybble-app`](crates/nybble-app) | GUI frontend (Iced 0.14 `tiny-skia` + CPU Noto Sans Mono glyph-atlas hex grid with `1/2/4/8` byte grouping, virtual base address, ASCII/Latin-1/UTF-16LE/UTF-16BE/EBCDIC encodings, Settings & Memory Budget Profiles, Command Palette & anomaly switcher, Live Watch Mode with build deltas, Pre-Save Integrity Checklist, User Schema Manager, Diff-to-Tab, right-click Context Menu, Split View, CPU Byte Histogram, overview minimap, persistent colored range bookmarks, `.nybble-workspace.toml`, diff hunk drawer & selective merge) + scriptable CLI (`inspect`, `diff`, `patch`, `hash`, `search --regex`, `dump`, `strings`, `slice`, `split`, `concat`, `import-ksy`, `validate-schema` with `-` stdin support) | `MIT OR Apache-2.0` |

### GUI Stack Choice

Nybble commits to **Iced 0.14 (`tiny-skia` CPU software renderer)** paired with a **custom CPU RGBA8 glyph-atlas hex grid** (`noto-sans-mono-bitmap`):
- Uniform permissive `MIT OR Apache-2.0` licensing across the entire workspace.
- Zero `wgpu` / Vulkan / Metal / DX12 dependency in default builds—predictable startup and rendering on VMs, containers, and RDP sessions.
- Custom 64-bit (`u64` / `f64`) virtual scrollbar avoiding `f32` coordinate precision collapse past ~13 MB.

## Installation & Releases

Prebuilt native bundles (`.dmg` universal macOS, `.AppImage`/`.tar.gz` Linux, `.msi`/`.zip` Windows) and checksums are published on [GitHub Releases](https://github.com/spiritual-labs/nybble/releases). Packaging manifests are maintained under [`packaging/manifests`](packaging/manifests):

- **Homebrew (macOS & Linux):** Formula [`nybble.rb`](packaging/manifests/homebrew/nybble.rb) and macOS Cask [`nybble-cask.rb`](packaging/manifests/homebrew/nybble-cask.rb)
- **WinGet (Windows):** [`SpiritualLabs.Nybble`](packaging/manifests/winget/SpiritualLabs.Nybble.yaml)
- **Scoop (Windows):** [`nybble.json`](packaging/manifests/scoop/nybble.json)
- **Arch AUR (Linux):** [`PKGBUILD`](packaging/manifests/aur/PKGBUILD) (`nybble-bin`)
- **Flathub (Linux):** [`io.github.spiritual_labs.Nybble.yml`](packaging/manifests/flathub/io.github.spiritual_labs.Nybble.yml)

## Quick Start

```bash
# Run tests across all crates
cargo test --workspace

# Launch the GUI with tabs, starting offset, byte grouping, virtual base address, format/schema, diff target, or workspace
cargo run --release -p nybble-app -- path/to/binary --offset 0x100 --read-only
cargo run --release -p nybble-app -- firmware.bin --watch
cargo run --release -p nybble-app -- firmware.bin --group 4 --base-address 0x08000000
cargo run --release -p nybble-app -- a.bin b.bin
cargo run --release -p nybble-app -- --workspace session.nybble-workspace.toml
cargo run --release -p nybble-app -- message.pb --format protobuf
cargo run --release -p nybble-app -- base.bin --diff patched.bin
cargo run --release -p nybble-app -- sample.qoi --schema schemas/qoi.toml

# Headless CLI inspection, layout export, container-attributed diff gate, patch apply, hashing, search, strings, and file tools (supports `-` stdin)
cargo run --release -p nybble-app -- inspect target/release/nybble --json --depth 2
cargo run --release -p nybble-app -- inspect header.bin --schema schemas/ --export rust
cargo run --release -p nybble-app -- diff base.bin target.bin --attribute-sections --max-delta-bytes 4096 --export fix.bps --json
cargo run --release -p nybble-app -- diff base.bin target.bin --markdown --diff-strings --min-string-len 6
cargo run --release -p nybble-app -- patch base.bin fix.bps -o patched.bin
cargo run --release -p nybble-app -- hash firmware.bin --crc-preset crc32c --json
cargo run --release -p nybble-app -- search firmware.bin --type u32 --value 0x11223344 --endian be --json
cargo run --release -p nybble-app -- search firmware.bin --regex "\x89PNG.{4}[A-Z]+" --json
cargo run --release -p nybble-app -- dump firmware.bin --offset 0x100 --length 64 --width 16 --group 2 --markdown
cargo run --release -p nybble-app -- import-ksy custom_format.ksy -o custom_format.toml
cargo run --release -p nybble-app -- strings firmware.bin --min-len 6 --json
cargo run --release -p nybble-app -- slice firmware.bin --offset 0x100 --length 256 -o header.bin
cargo run --release -p nybble-app -- validate-schema schemas/

# Verify software rendering and 10 GiB sparse-file handling headlessly
cargo run --release -p nybble-app -- --headless-check

# Run performance benchmarks (10 GiB sparse open, paged reads, 60-row CPU rasterization, parsers, search, diff/BPS)
cargo run --release -p nybble-app -- --benchmark

# Validate native packaging configs & manifests and build local macOS bundle/DMG
python3 scripts/render-manifests.py --check
./scripts/package-macos.sh --out-dir dist
```

## Keyboard Shortcuts

- `Cmd/Ctrl+K` / `Cmd/Ctrl+Shift+P` — Command Palette & Anomaly Quick-Switcher (`!` anomalies, `@` offsets/VA, `#` bookmarks, `>` commands)
- `Cmd/Ctrl+,` — Settings & Preferences modal (hex display, encodings, safety defaults, live Memory Budget profiles & page-cache telemetry)
- `Cmd/Ctrl+N` / `Cmd/Ctrl+O` / `Cmd/Ctrl+T` / `Cmd/Ctrl+W` — New Empty File, Open, Open in New Tab, Close Tab (`Ctrl+Tab` / `Ctrl+Shift+Tab` switch tabs)
- `Cmd/Ctrl+S` / `Cmd/Ctrl+Shift+S` — Save (with optional Pre-Save Integrity Repair Checklist) / Save As
- `Cmd/Ctrl+F` / `Cmd/Ctrl+G` / `Cmd/Ctrl+E` / `Cmd/Ctrl+B` / `Cmd/Ctrl+Shift+T` — Find & Replace, Go to Offset/`@VA`/Range (`0x10..0x40`, `0x10 +64`), Select Block/Range, Bookmarks, Fill & Bitwise Transform
- `Cmd/Ctrl+[` / `Cmd/Ctrl+]` (or `Alt+Left` / `Alt+Right`) — Navigate Back / Forward across cursor jumps (plus `Follow Pointer` for `u32`/`u64` targets in Inspector, Context Menu & Command Palette)
- `Cmd/Ctrl+I` (or `Insert`) / `Tab` — Toggle Insert/Overwrite mode / Switch Hex & Text column (when Text Column is enabled)
- `Cmd/Ctrl+=` / `Cmd/Ctrl+-` / `Cmd/Ctrl+0` — Zoom In, Zoom Out, and Reset Hex Grid font size (`Normal` / `Medium` / `Large`)
- `Cmd/Ctrl+Z` / `Cmd/Ctrl+Shift+Z` (or `Cmd/Ctrl+Y`) — Undo / Redo (`Cmd/Ctrl+C` / `Cmd/Ctrl+V` smart Copy/Paste)
- `F8` / `Shift+F8` — Next / Previous diff hunk in Side-by-Side Diff mode

## Patch Formats

Nybble supports three binary/text patch formats when saving diffs or applying edits to another copy of a file:

| Format | Extension | What It Does | Best For |
| :--- | :--- | :--- | :--- |
| **BPS (Verified Binary)** | `.bps` | Stores overwrites, inserts, and deletes compactly for files of any size, plus CRC32 checks on the source, target, and patch itself. | **Recommended default** for sharing reliable binary patches that refuse to corrupt the wrong file. |
| **IPS (Legacy Binary)** | `.ips` | Stores simple fixed-offset overwrites (plus RLE fills) without length shifting or checksum verification; capped at 16 MiB (`0xFFFFFF`). | Compatibility with older ROM hacking and legacy firmware tools. |
| **Unified Hex (Text Diff)** | `.hexpatch` | Plain-text hunk diff showing original and new hex bytes with surrounding context. | Code review, documentation, git diffs, and human inspection before applying. |

## Non-Goals

Nybble is a fast, lightweight hex editor with zero-config structure inspection. To keep startup instant, memory usage low, and maintenance sustainable, the following are explicitly **out of scope**:

- **No disassembler, decompiler, or debugger.** Nybble inspects and edits bytes; it will not embed Capstone, LLVM, or control-flow graphs. Use Ghidra, Cutter, or Binary Ninja for reverse engineering.
- **No raw physical disk forensics or live RAM dumping.** Direct volume/sector carving, RAID reconstruction, and process memory editing require elevated privileges and OS-specific drivers better served by WinHex or dedicated forensics suites.
- **No embedded scripting runtime.** Nybble will not ship a Python, Lua, or Turing-complete pattern engine inside the editor. External format support will remain strictly declarative and non-executable.
- **No mandatory GPU acceleration or WebView/Electron shell.** Every view must remain responsive using CPU rendering alone so Nybble works reliably in VMs, containers, older hardware, and Remote Desktop sessions.
- **No dockable IDE sprawl.** Nybble favors a calm, fixed, predictable layout over dozens of floating panels, plugin marketplaces, or hex-themed mini-apps.

## Roadmap

- **v0.1 — HxD Daily-Driver Baseline:** Piece table + 64 KiB LRU cache, CPU RGBA8 software grid, SIMD search, 5 built-in parsers.
- **v0.2 — Declarative Format Expansion:** Non-Turing-complete TOML schema engine + SQLite, MP4, PDF, and WAV parsers + hover breadcrumbs.
- **v0.3 — Binary Diff & Patch Export:** Side-by-side sync-scroll diff view + IPS/BPS/Unified-Hex patch export and undoable import.
- **v0.4 — Distribution & Platform Polish:** Native `.app`/`.dmg`, `.AppImage`/`.desktop`, `.msi`/`.zip`, icons, package-manager manifests, and patch/diff fuzzing.
- **v0.5 — Premium Craft & Daily-Driver Polish:** Dark / Light / High-Contrast themes, persistent config & auto-loaded user schemas, dirty-byte & bookmark overlays, wildcard hex search & replace/replace-all, editable Data Inspector, selection SHA-256/CRC32/entropy stats, and focus-triggered external file reload banner.
- **v0.6 — Ecosystem Depth & Headless CLI Power:** Scriptable headless CLI subcommands (`inspect`, `diff`, `patch`, `validate-schema`), expanded zero-config parsers (WASM, PCAP/PCAPNG, TAR, GZIP, Zstandard, JPEG, WebP, GIF + explicit Protobuf wire-format decoder), curated bundled schema pack (`ico`, `midi`, `ogg`, `nes`), and lightweight multi-file tabs (`Cmd+T`, `Cmd+W`, `Ctrl+Tab`).
- **v0.7 — Deep Inspection, Transforms & Visual Orientation:** Rich Data Inspector (timestamps, UUID/GUID, ULEB128/SLEB128, `f16`, RGBA swatch + clickable bit toggles), clickable Find-All & Strings Extractor results drawer, typed numeric / UTF-16 search, Fill / Insert Block & bitwise/arithmetic transforms, extended checksums & hashes (`BLAKE3`, `SHA-512`, `SHA-1`, `MD5`, `Adler-32`, `CRC-16/32C/64` & custom CRC), CPU-drawn 256-bin Byte Histogram & Overview Minimap, `1/2/4/8` byte grouping & virtual base-address rebasing, file tools (`Save Selection`, `Insert File`, `Split`, `Concatenate`), declarative schema bitfields / checksum verification / two-way tree editing, and container-attributed CI diff gates.
- **v0.8 — Power-User Workflows & Pipeline Polish:** Persistent colored range bookmarks, portable multi-tab `.nybble-workspace.toml` sessions, collapsible Diff Hunk drawer with single-undo selective merge, Dual-Pane Split View, multi-language/Intel HEX/S-Record/Base64 copy & auto-detect smart paste, selectable ASCII / Latin-1 / UTF-16LE / EBCDIC text column encodings, and scriptable `hash` / `search` / `strings` / `slice` / `split` / `concat` CLI pipelines with `-` stdin support.
- **v0.9 — Preflight Safety, Settings & Ecosystem:** Keyboard-first Command Palette & anomaly quick-switcher (`Cmd+K`), Pre-Save Integrity Repair Checklist (`PNG`, `PE`, `WAV`, `TAR` & TOML `verify` fields), Opt-In Live Watch File Mode (`--watch`) with build-delta attribution, C struct / Rust `#[repr(C, packed)]` / CSV layout exporter (`inspect --export`), in-app User Schema Manager & starter schema generator, offline Kaitai Struct (`.ksy`) → Nybble `.toml` importer (`Schema Manager -> Import .ksy...` & `nybble import-ksy`), expanded 11-schema bundled pack (adding `flac`, `dds`, `uf2`, `mbr`, `tga`), whole-file cryptographic hashing toolbar button, Diff-to-Tab comparisons, right-click hex/diff Context Menu, New Empty File tabs (`Cmd+N`), persistent Settings modal (`Cmd+,`) with `Low` / `Balanced` / `High` Memory Budget profiles & live page-cache controls, Everyday Navigation (`Select Block` `Cmd+E`, `GoTo` range expressions, per-tab Jump Back/Forward `Cmd+[` / `Cmd+]`, and `Follow Pointer` for `u32`/`u64` offsets & VAs), Display & Session Polish (hex grid font zoom `Cmd+=`/`-`/`0`, opt-in Restore Last Session on launch, and Revert to Saved), and Search & Export (`Regex` linear-time search in GUI + `nybble search --regex`, and `xxd` / Markdown hex dump copy & export via GUI + `nybble dump`).

## Project Links & Docs

- [Changelog](CHANGELOG.md) — Release notes starting at `v0.9.0`
- [Benchmarks & Headless Verification](docs/benchmarks.md) — 10 GiB I/O, CPU rasterizer FPS, and memory footprint measurements
- [Contributing Guide](CONTRIBUTING.md) — Build instructions, architecture rules, and adding `.toml` / `.ksy` schemas
- [Security Policy](SECURITY.md) — Vulnerability reporting via GitHub Security Advisories

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.
