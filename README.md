<div align="center">

<img src="packaging/icons/nybble.svg" width="92" alt="Nybble logo" />

# Nybble

**A fast, lightweight, cross-platform hex editor written in safe Rust, with zero-config binary structure parsing and no GPU requirement.**

[![CI](https://github.com/spiritual-labs/nybble/actions/workflows/ci.yml/badge.svg)](https://github.com/spiritual-labs/nybble/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/spiritual-labs/nybble?color=88C0D0)](https://github.com/spiritual-labs/nybble/releases)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-5E81AC.svg)](#license)
[![Rust 2024 · Safe](https://img.shields.io/badge/rust-2024%20%7C%20forbid(unsafe__code)-EBCB8B.svg)](CONTRIBUTING.md#project-principles)
[![CPU Software Renderer](https://img.shields.io/badge/renderer-Iced%200.14%20tiny--skia%20(zero%20wgpu)-A3BE8C.svg)](docs/benchmarks.md)

[Features](#features) · [Visual Tour](#visual-tour) · [Formats & Schemas](#supported-formats--schemas) · [Benchmarks](#benchmarks) · [CLI & CI](#cli--ci-pipelines) · [Install](#installation) · [Architecture](#architecture) · [Shortcuts](#keyboard-shortcuts)

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/screenshots/hero-dark.png" />
  <source media="(prefers-color-scheme: light)" srcset="docs/screenshots/hero-light.png" />
  <img src="docs/screenshots/hero-dark.png" width="100%" alt="Nybble inspecting a PNG image with Data Inspector, Bookmarks, Overview Minimap, and expanded Structure Tree" />
</picture>

<p><em>Nybble inspecting a PNG file: live <code>u32=512</code> Data Inspector, colored range Bookmarks, Overview Minimap, highlighted hex spans, and expandable Structure Tree with one-click C / Rust / CSV export.</em></p>

</div>

---

Inspired by classic editors like **HxD**, **Nybble** opens 4 KB headers and 50 GB disk images instantly using a piece table over a paged 64 KiB LRU reader, renders crisply on the CPU alone via Iced `tiny-skia` and Noto Sans Mono (so it works inside VMs, containers, and Remote Desktop), and pairs a calm multi-tab desktop UI with a scriptable headless CLI.

| 10 GiB Open Latency | CPU Hex Grid Ceiling | Zero-Config + Schemas | Memory & GPU Safety |
| :---: | :---: | :---: | :---: |
| **`0.030 ms`** mean | **`851 FPS`** `1x` · **`226 FPS`** `2x` HiDPI | **18 parsers · 11 `.toml` schemas** | **`#![forbid(unsafe_code)]`** |
| 64 KiB LRU paged I/O (`O(1)` startup) | Zero `wgpu`, Vulkan, Metal, or DX12 | Auto-detect, `.ksy` import, checksum repair | CPU-only `~35.5 MiB` max RSS (10 GiB check) |

<sub>Measured on an Apple M4 Pro; see [Benchmarks](#benchmarks).</sub>

---

## Features

### Instant 50 GB Editing & Configurable Grid
- **Copy-on-write piece table over paged I/O:** Opens multi-gigabyte images in sub-millisecond time through a 64 KiB-page LRU reader (`55.3 us` cold / `0.08 us` warm `4 KiB` reads at `5 GiB`), with atomic saves (edits that only overwrite bytes are written into the file in place when it is 64 MiB or larger, when it has other hard links on Unix, or when Nybble is not permitted to create a temporary file in its folder), Undo/Redo, Revert to Saved, and Insert/Overwrite (`Cmd/Ctrl+I`).
- **Configurable CPU glyph-atlas viewport:** Crisp Noto Sans Mono grid supporting `8 / 16 / 32` bytes per row, `1 / 2 / 4 / 8` byte grouping, hex/decimal offsets, virtual base address rebasing (`--base-address`), `ASCII / Latin-1 / UTF-16LE / UTF-16BE / EBCDIC` text columns, and `Cmd/Ctrl+=` / `-` / `0` font zoom (`Normal`, `Medium`, `Large`).
- **Orientation & navigation:** `64-bit` (`u64`/`f64`) virtual scrollbar without `f32` precision collapse, 256-bucket **Overview Minimap**, persistent colored range **Bookmarks**, **Dual-Pane Split View**, per-tab **Jump Back/Forward** (`Cmd/Ctrl+[` / `Cmd/Ctrl+]`), **Select Block** (`Cmd/Ctrl+E`), range expressions (`0x10..0x40`, `0x10 +64`), and one-click **Follow Pointer** for `u32`/`u64` targets.
- **Multi-tab & portable workspaces:** Multi-file tabs (`Cmd/Ctrl+N` New Empty File, `Cmd/Ctrl+T`, `Cmd/Ctrl+W`, `Ctrl+Tab`), optional session restore, and portable `.nybble-workspace.toml` workspace files (at most 2 MiB, 64 open tabs, and 10,000 bookmarks; relative paths resolve against the workspace file's folder, and a tab opens writable only if it sets `read_only = false`).

### Zero-Config Parsing, Safety & Custom Schemas
- **Automatic structure detection:** Magic-byte sniffing + depth-capped, fuzz-tested lazy tree parsing (`PNG`, `ZIP/ZIP64`, `PE`, `ELF`, `Mach-O`, `SQLite`, `MP4`, `PDF`, `WAV`, `WASM`, `PCAP/PCAPNG`, `TAR`, `GZIP`, `Zstd`, `JPEG`, `WebP`, `GIF`, plus opt-in `Protobuf`), and 11 built-in TOML schemas (`BMP`, `DDS`, `FLAC`, `ICO`, `MBR`, `MIDI`, `NES`, `OGG`, `QOI`, `TGA`, `UF2`).
- **Pre-Save Integrity Repair Checklist:** Automatically flags and repairs stale `PNG` chunk CRC32s, `PE` header checksums, `WAV` RIFF sizes, `TAR` octal checksums, and TOML `verify` fields in a single undoable step.
- **User Schema Manager & Kaitai Struct `.ksy` importer:** Drop custom `.toml` schemas into the `schemas/` folder of your [config directory](#configuration--data), scaffold starter schemas from any open binary, or convert offline **Kaitai Struct (`.ksy`)** specs into deterministic Nybble `.toml` schemas via UI or CLI.
- **Watch Mode & Settings:** Opt-in `--watch` auto-reload banner with byte delta attribution for firmware/compiler builds, also if a tool overwrites the file in place (for that, the last two builds of up to `8`, `32` or `64 MiB` each, depending on the memory profile, are kept in memory), plus a persistent Settings modal (`Cmd/Ctrl+,`) with **`Low` (`4 MiB`) / `Balanced` (`16 MiB`) / `High` (`64 MiB`)** Memory Budget profiles and live page-cache controls.

### Deep Inspection, Search & Binary Transforms
- **Editable Data Inspector & Stats:** Live `u8`..`i64`, `f16`/`f32`/`f64`, timestamps, UUID/GUID, ULEB128/SLEB128, RGBA color swatch, clickable bit toggles, whole-file or selection multi-hashes (**BLAKE3**, **SHA-512**, **SHA-256**, **SHA-1**, **MD5**, **Adler-32**, **CRC-16/32/32C/64** & custom CRC), Shannon entropy, and CPU-rendered 256-bin **Byte Histogram**.
- **Search, Replace & Strings Drawer:** Chunked SIMD `memchr::memmem` search (`8.44 GiB/s`), hex wildcards (`??`), typed numeric (`u16`/`u32`/`u64`/`f32`/`f64`), UTF-8/UTF-16, linear-time **Regex**, and clickable Find-All / **Strings Extractor** (`ASCII` + `UTF-16LE/BE`) drawers.
- **Multi-format Copy / Smart Paste & Transforms:** Context-menu & shortcut copy as `Hex`, `C`, `Rust`, `Python`, `Go`, `Base64`, `Intel HEX`, `S-Record`, **`xxd` Hex Dump**, or **Markdown table**, plus Fill/Insert Block, XOR/ADD/shift/byte-swap transforms, Slice, Split, and Concatenate.

### Side-by-Side Binary Diff, Merge & Patching
- **Diff with any file, tab, or unsaved changes:** Structural (anchor-based insert/delete) or aligned streaming diff (`4.95 GiB/s`, `O(1)` memory) with synchronized scrolling, right-click diff copy, **Diff Hunks Drawer** (`F8`/`Shift+F8`), and single-undo `Merge -> L`.
- **Verified & portable patch export:** Export or apply **BPS** (verified CRC32 source/target/patch), **IPS** (legacy fixed-offset overwrites), or **Unified Hex** (`.hexpatch` text review diffs).

---

## Visual Tour

<table>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/screenshots/diff-hunks.png"><img src="docs/screenshots/diff-hunks.png" alt="Side-by-Side Diff and Diff Hunks Drawer" width="100%" /></a>
      <br />
      <strong>Side-by-Side Diff &amp; Selective Hunk Merge</strong>
      <br />
      Compare any tab or binary with synchronized scroll, diff minimap bands, <code>F8</code> hunk navigation, single-undo <code>Merge -&gt; L</code>, and BPS / IPS / Unified Hex patch export.
    </td>
    <td width="50%" valign="top">
      <a href="docs/screenshots/command-palette.png"><img src="docs/screenshots/command-palette.png" alt="Command Palette and Anomaly Switcher" width="100%" /></a>
      <br />
      <strong>Command Palette &amp; Anomaly Quick-Switcher (<code>Cmd/Ctrl+K</code>)</strong>
      <br />
      Instantly surface <code>!</code> checksum/header anomalies, <code>@</code> parsed structure nodes, bookmarks, tabs, and editor actions from the keyboard.
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <a href="docs/screenshots/integrity-checklist.png"><img src="docs/screenshots/integrity-checklist.png" alt="Pre-Save Integrity Repair Checklist" width="100%" /></a>
      <br />
      <strong>Pre-Save Integrity Check &amp; Repair Checklist</strong>
      <br />
      Catches stale chunk CRC32s, PE checksums, RIFF sizes, or TOML schema <code>verify</code> mismatches before writing—and repairs selected fields in one undoable batch.
    </td>
    <td width="50%" valign="top">
      <a href="docs/screenshots/settings-memory.png"><img src="docs/screenshots/settings-memory.png" alt="Settings and Memory Budget Profiles" width="100%" /></a>
      <br />
      <strong>Settings &amp; Memory Budget Profiles (<code>Cmd/Ctrl+,</code>)</strong>
      <br />
      Configure themes, grid layout, default read-only/edit safety, Watch poll cadence, and live per-tab LRU page-cache &amp; undo memory budgets.
    </td>
  </tr>
</table>

<details>
<summary><strong>Preview Light Theme screenshot</strong> (Light and High Contrast themes are also included)</summary>
<br />
<img src="docs/screenshots/hero-light.png" width="100%" alt="Nybble in Light Theme showing PNG structure tree and bookmarks" />
</details>

---

## Supported Formats & Schemas

Nybble's own parsers are safe Rust (`#![forbid(unsafe_code)]`) and depth-capped, and the schema language is non-Turing-complete. The parsers are fuzzed with `cargo-fuzz` (including a scheduled smoke run in CI), and a panic on crafted input is treated as a security bug (see [SECURITY.md](SECURITY.md)).

| Category | Built-in Parsers (`18`) | Built-in `.toml` Schemas (`11`) |
| :--- | :--- | :--- |
| **Executables & Bytecode** | `PE / COFF`, `ELF`, `Mach-O` (incl. Fat), `WebAssembly` | — |
| **Media & Graphics** | `PNG`, `JPEG`, `WebP`, `GIF`, `MP4 / ISO-BMFF`, `WAV / RIFF` | [`bmp`](schemas/bmp.toml), [`dds`](schemas/dds.toml), [`flac`](schemas/flac.toml), [`ico`](schemas/ico.toml), [`midi`](schemas/midi.toml), [`ogg`](schemas/ogg.toml), [`qoi`](schemas/qoi.toml), [`tga`](schemas/tga.toml) |
| **Archives & Streams** | `ZIP / ZIP64`, `TAR`, `GZIP`, `Zstandard` | — |
| **Databases, Firmware & Disk** | `SQLite 3`, `PDF`, `PCAP / PCAPNG`, `Protobuf` (opt-in: `--format protobuf`) | [`mbr`](schemas/mbr.toml), [`nes`](schemas/nes.toml), [`uf2`](schemas/uf2.toml) |

Every format except Protobuf is detected automatically, by magic bytes or, for TGA, by file extension; Protobuf data has no signature, so it is opt-in. The 11 schemas are compiled into the binary and need no setup either; their sources live in [`schemas/`](schemas). Your own schemas are tried before them, and a user schema with the same `id` replaces the built-in one.

Custom formats take minutes to define in readable TOML (with bitfields, enums, little/big endianness, field references such as `len_from` / `count_from` / `offset_from`, and `verify` checksums), or can be converted from **Kaitai Struct (`.ksy`)** files:

```bash
nybble import-ksy my_protocol.ksy -o my_protocol.toml
nybble validate-schema my_protocol.toml
nybble inspect capture.bin --schema my_protocol.toml
```

To load a schema automatically, copy it into the `schemas/` folder of your config directory (`~/.config/nybble/schemas/` on Linux and macOS, `%APPDATA%\nybble\schemas\` on Windows; see [Configuration & data](#configuration--data)). The GUI's Schema Manager can also import `.ksy` files straight into that folder.

The [schema reference](docs/schema-reference.md) describes every key and field kind, how Nybble picks a schema for a file, the limits, and how to test a schema.

<details>
<summary><strong>Example declarative schema:</strong> <code>schemas/qoi.toml</code></summary>

```toml
name = "QOI Image"
id = "qoi"
endian = "big"

[[magics]]
offset = 0
hex = "71 6F 69 66"

[[fields]]
name = "Magic"
kind = "ascii"
len = 4
color = "signature"

[[fields]]
name = "Width"
kind = "u32"
color = "header"

[[fields]]
name = "Height"
kind = "u32"
color = "header"

[[fields]]
name = "Channels"
kind = "u8"
color = "metadata"

[fields.enum_values]
3 = "RGB"
4 = "RGBA"

[[fields]]
name = "Colorspace"
kind = "u8"
color = "metadata"

[fields.enum_values]
0 = "sRGB + linear alpha"
1 = "All channels linear"

[[fields]]
name = "Encoded Pixels"
kind = "bytes"
len_to_eof = true
trim_end = 8
color = "payload"

[[fields]]
name = "End Marker"
kind = "bytes"
len = 8
color = "footer"
```

</details>

---

## Benchmarks

Measured via `./target/release/nybble --benchmark` and `/usr/bin/time -l ./target/release/nybble --headless-check` (GNU `time` on Linux: `/usr/bin/time -v`) on an Apple M4 Pro (macOS `arm64`, 6.5 MB stripped `--release` binary, `tiny-skia` software renderer only). Expect different numbers on other hardware:

| Workload | Measured Result | Notes |
| :--- | :--- | :--- |
| **10 GiB sparse file open** | **`0.030 ms`** mean (`0.149 ms` p99) | Instant startup via `Document::open` |
| **Random `4 KiB` read @ `5 GiB`** | **`55.3 us`** cold · **`0.08 us`** warm | Stateless `FileExt::read_at` + 64 KiB LRU cache |
| **60×16 CPU RGBA8 grid (`1x` / `2x` HiDPI)** | **`1.175 ms`** (`~851 FPS`) / **`4.434 ms`** (`~226 FPS`) | `Noto Sans Mono` glyph atlas + overlays |
| **Self-binary (`Mach-O`) parse + expand** | **`0.083 ms`** (`32` nodes) | Zero-config structure tree |
| **Streaming SIMD search (`64 MiB`)** | **`8.44 GiB/s`** (`7.40 ms`) | `memchr::memmem` across 1 MiB chunks |
| **Aligned streaming diff (`16 MiB`)** | **`4.95 GiB/s`** (`3.16 ms`) | `O(1)` memory chunked comparison |
| **Pure-Rust BLAKE3 hash (`16 MiB`)** | **`1.01 GiB/s`** (`15.54 ms`) | Single-threaded safe Rust Merkle hasher |
| **10 GiB headless software check** | **`0.03 s`** wall · **`~35.5 MiB`** max RSS | Full open + PNG parse + scrub + `1x`/`2x` render |

See [docs/benchmarks.md](docs/benchmarks.md) for the complete table, cross-platform CI matrix, and reproduction steps.

---

## CLI & CI Pipelines

Most inspection, diff/patch, hashing, and search workflows are also scriptable in CI/shell pipelines (`-` reads stdin for `inspect`, `diff`, `hash`, `search`, `strings`, `dump`, `slice`, `split`, and the base file of `patch`; stdin and pipes such as `<(command)` may hold up to 256 MiB). Running `nybble` without a subcommand opens the GUI, which needs a graphical session; the subcommands run headless. On Windows, `nybble` in cmd or PowerShell runs the console build `nybble.com` (see [Installation](#installation)).

```bash
# Launch GUI with file offsets, firmware base addresses, live build watch mode, or multi-tab diff
nybble firmware.bin --group 4 --base-address 0x08000000 --offset 0x100
nybble firmware.bin --watch
nybble base.bin --diff patched.bin
nybble --workspace session.nybble-workspace.toml

# Headless inspection, JSON output, and C / Rust #[repr(C, packed)] / CSV struct export
nybble inspect target/release/nybble --json --depth 2
nybble inspect packaging/icons/nybble-512.png --export rust
nybble inspect header.bin --schema my_format.toml --export c

# Container-attributed binary diff CI gate, Markdown diff summary, and verified BPS patching
nybble diff base.bin target.bin --attribute-sections --max-delta-bytes 4096 --export fix.bps --json
nybble diff base.bin target.bin --markdown --diff-strings --min-string-len 6
nybble patch base.bin fix.bps -o patched.bin

# Streaming hashing, regex / typed numeric search, xxd / Markdown dumps, strings, and slicing
nybble hash firmware.bin --crc-preset crc32c --json
nybble search firmware.bin --regex "(?s)\x89PNG\r\n\x1a\n.{4}IHDR" --json
nybble search firmware.bin --type u32 --value 0x11223344 --endian be --json
nybble dump packaging/icons/nybble-512.png --offset 0 --length 48 --markdown
nybble strings firmware.bin --min-len 6 --json
nybble slice firmware.bin --offset 0x100 --length 256 -o header.bin
```

The `--regex` example finds PNG images embedded in a firmware image. Patterns match raw bytes: write arbitrary byte values as `\xHH` (other characters match their UTF-8 encoding). Start the pattern with `(?s)` if `.` should also match newline bytes (`0x0A`), or with `(?i)` (or pass `-i`) for ASCII case-insensitive matching; `^` / `$` anchors are not supported. A match is at most 4 KiB (4,096 bytes) long: a longer run, such as `\x00+` over 10,000 zero bytes, is reported as consecutive matches of up to 4 KiB, and a pattern that needs more bytes to match is not found. Repetition counts (`{n}`, `{m,n}`, `{n,}`) go up to 64 and groups nest at most 128 deep; a pattern that compiles to more than 1,024 states, such as `(a{64}){64}`, is rejected.

Commands that write files (`-o`, `diff --export`, `split`), like the GUI's Save As and exports, write each one atomically through a temporary file next to it. On Unix they refuse to write through a symbolic link that another user could have placed to redirect the output (an output path that is itself a link in a world-writable directory such as `/tmp` always counts), or to replace a file that has other hard links; for a link, give the path of the file or directory it leads to instead.

<details>
<summary><strong>Sample real output:</strong> <code>nybble dump ... --markdown</code> &amp; <code>nybble inspect ... --export rust</code></summary>

```markdown
| Offset | Hex | ASCII |
| --- | --- | --- |
| `00000000` | `89 50 4E 47 0D 0A 1A 0A 00 00 00 0D 49 48 44 52` | `.PNG........IHDR` |
| `00000010` | `00 00 02 00 00 00 02 00 08 06 00 00 00 F4 78 D4` | `..............x.` |
| `00000020` | `FA 00 00 2B 82 49 44 41 54 78 DA ED DD 5F 88 9D` | `...+.IDATx..._..` |
```

```rust
// Generated by Nybble from parsed PNG layout (nybble-512.png)

#[repr(C, packed)]
#[derive(Debug, Clone, Copy)]
pub struct Nybble512Png {
    pub png_signature: [u8; 8], // @ 0x0 (8 B): 89 50 4E 47 0D 0A 1A 0A
    pub ihdr_length: u32, // @ 0x8 (4 B): 13 bytes
    pub ihdr_chunk_type: u32, // @ 0xC (4 B): IHDR
    pub ihdr_chunk_data_width: u32, // @ 0x10 (4 B): 512 px
    pub ihdr_chunk_data_height: u32, // @ 0x14 (4 B): 512 px
    pub ihdr_chunk_data_bit_depth: u8, // @ 0x18 (1 B): 8
    pub ihdr_chunk_data_color_type: u8, // @ 0x19 (1 B): 6
    pub ihdr_chunk_data_compression: u8, // @ 0x1A (1 B): 0
    pub ihdr_chunk_data_filter: u8, // @ 0x1B (1 B): 0
    pub ihdr_chunk_data_interlace: u8, // @ 0x1C (1 B): 0
    pub ihdr_crc32: u32, // @ 0x1D (4 B): 0xF478D4FA [OK]
    pub idat_length: u32, // @ 0x21 (4 B): 11138 bytes
    pub idat_chunk_type: u32, // @ 0x25 (4 B): IDAT
    pub idat_chunk_data: [u8; 11138], // @ 0x29 (11138 B): 11138 bytes
    pub idat_crc32: u32, // @ 0x2BAB (4 B): 0x44B5220A [OK]
    pub iend_length: u32, // @ 0x2BAF (4 B): 0 bytes
    pub iend_chunk_type: u32, // @ 0x2BB3 (4 B): IEND
    pub iend_crc32: u32, // @ 0x2BB7 (4 B): 0xAE426082 [OK]
}
```

</details>

---

## Installation

[GitHub Releases](https://github.com/spiritual-labs/nybble/releases) is currently the only install channel. Each release has prebuilt native bundles (`.dmg` universal macOS, `.AppImage`/`.tar.gz` Linux, `.msi`/`.zip` Windows), SHA-256 checksums, and rendered package-manager manifests (`nybble-v*-package-manifests.tar.gz`). The package-manager channels below are **planned but not published yet**, so `brew`, `winget`, `scoop`, AUR helpers, and `flatpak` will not find Nybble. Their manifest templates (`@VERSION@` / `@SHA256_*@`) are maintained under [`packaging/manifests`](packaging/manifests):

| Platform / Manager | Package / Bundle | Status / Template |
| :--- | :--- | :--- |
| **macOS / Linux / Windows** | Native `.dmg`, `.AppImage`, `.tar.gz`, `.msi`, `.zip` | **Available** on [GitHub Releases](https://github.com/spiritual-labs/nybble/releases) |
| **Homebrew (macOS & Linux)** | Formula · macOS Cask | Planned · [`nybble.rb`](packaging/manifests/homebrew/nybble.rb) · [`nybble-cask.rb`](packaging/manifests/homebrew/nybble-cask.rb) |
| **WinGet (Windows)** | Package manifest | Planned · [`SpiritualLabs.Nybble.yaml`](packaging/manifests/winget/SpiritualLabs.Nybble.yaml) |
| **Scoop (Windows)** | App manifest | Planned · [`nybble.json`](packaging/manifests/scoop/nybble.json) |
| **Arch Linux (AUR)** | Binary package | Planned · [`PKGBUILD`](packaging/manifests/aur/PKGBUILD) |
| **Flathub (Linux)** | Flatpak | Planned · [`io.github.spiritual_labs.Nybble.yml`](packaging/manifests/flathub/io.github.spiritual_labs.Nybble.yml) |

**Linux requirements:** the prebuilt `x86_64` Linux binaries (`.tar.gz`, `.AppImage`) need **glibc 2.28 or newer** (Debian 10+, Ubuntu 20.04+, RHEL / AlmaLinux / Rocky 8+, Fedora 29+, Arch). The GUI needs a Wayland or X11 session and loads the desktop's libraries at runtime: `libxkbcommon`, plus `libX11`, `libX11-xcb`, `libXcursor`, `libXi` and `libxkbcommon-x11` on X11, or `libwayland-client` on Wayland. File dialogs go through `xdg-desktop-portal` (via `libdbus`), with `zenity` as a fallback. Desktop installs normally have all of these; on minimal systems install `libxkbcommon-x11` (Debian/Ubuntu: `libxkbcommon-x11-0`). The CLI subcommands need only glibc.

**Windows:** releases ship `nybble.exe` (the GUI) next to `nybble.com` (a console build for the command line); in cmd or PowerShell, `nybble <command>` runs `nybble.com`, so output and exit codes reach your terminal.

### Build & Verify from Source

Requires Rust `1.92+` (`edition = "2024"`). On Debian/Ubuntu, install the GUI build dependencies first:

```bash
sudo apt-get install -y libxkbcommon-dev libwayland-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev pkg-config
```

The crates are not published on crates.io. To build and install the `nybble` binary (into `~/.cargo/bin`) straight from this repository:

```bash
cargo install --locked --git https://github.com/spiritual-labs/nybble nybble-app
```

On Windows, `cargo install` builds the GUI `nybble.exe`, whose commands print nothing in a terminal: add `--features console` for a command-line build, or use the release `.zip` or `.msi`, which ship both `nybble.exe` and `nybble.com`.

Or clone it to run the tests and the headless self-check first:

```bash
git clone https://github.com/spiritual-labs/nybble.git
cd nybble

cargo test --workspace
cargo run --release -p nybble-app -- --headless-check
cargo run --release -p nybble-app
```

### Configuration & data

Nybble keeps its settings and your user data in one config directory:

| OS | Config directory |
| :--- | :--- |
| **Linux & macOS** | `$XDG_CONFIG_HOME/nybble`, or `~/.config/nybble` when `XDG_CONFIG_HOME` is unset or empty |
| **Windows** | `%APPDATA%\nybble` (usually `C:\Users\<you>\AppData\Roaming\nybble`) |

Set the `NYBBLE_CONFIG_DIR` environment variable to use a different directory, for example for a portable setup, or point it at an empty directory in CI so that your own schemas cannot change the output (`NYBBLE_CONFIG_DIR="$(mktemp -d)" nybble inspect firmware.bin --json`). Settings (`Cmd/Ctrl+,`) shows the directory in use, with **Open Folder** and **Copy Path** buttons.

| Path | Contents |
| :--- | :--- |
| `config.toml` | Settings (theme, grid layout, text encoding, endianness, edit and safety defaults, session restore, Watch interval, memory profile) and the paths of the 8 most recently opened files |
| `schemas/` | Your own `.toml` schemas, loaded automatically by the GUI, `inspect`, and `diff --attribute-sections`. The Schema Manager saves new and imported schemas here, and a schema with the same `id` as a built-in one replaces it |
| `bookmarks/` | Bookmarks, one `.toml` file per bookmarked file, named after a hash of that file's full path |
| `last-session.nybble-workspace.toml` | The tabs to reopen on launch, kept only while **Session Restore** is on |

To reset, use **Reset Defaults** (keeps the recent-files list) or **Clear Recent** in Settings, or quit Nybble and delete `config.toml` or the whole directory; deleting the directory also removes your schemas, bookmarks, and saved session. Nybble starts with default settings when `config.toml` is missing. When `config.toml` or a bookmarks file holds something Nybble cannot read, it keeps the original as `<name>.invalid-<unix-seconds>` next to it (at most five such copies per file), uses what it could read, and says so in the status bar; a saved session that cannot be restored is moved aside under such a name.

---

## Architecture

```mermaid
flowchart LR
    Core["nybble-core\nPiece Table · 64 KiB LRU I/O\nSIMD/Regex Search · Hashes · Diff/Patch"] --> Formats["nybble-formats\n18 Built-in Parsers\nTOML Schemas · .ksy Importer · Integrity Repair"]
    Core --> App["nybble-app\nIced tiny-skia CPU GUI\nRGBA8 Glyph Grid · Scriptable CLI"]
    Formats --> App
```

| Crate | Purpose | License |
| :--- | :--- | :--- |
| [`nybble-core`](crates/nybble-core) | Piece table, 64 KiB LRU paged I/O, streaming SIMD / wildcard / UTF-16 / typed numeric / linear-time regex search & strings extractor, bitwise & fill transforms, BLAKE3 / SHA-512 / SHA-256 / SHA-1 / MD5 / custom CRC & 256-bin histogram stats, rich Data Inspector, multi-format copy & smart paste (`Hex`, `C`, `Rust`, `Python`, `Go`, `Base64`, `Intel HEX`, `S-Record`, `xxd`, Markdown), binary diff & IPS/BPS/Unified-Hex patch engine | `MIT OR Apache-2.0` |
| [`nybble-formats`](crates/nybble-formats) | Magic-byte sniffer + lazy, depth-capped, fuzz-tested parsers (18 formats + explicit Protobuf) + declarative TOML schema engine with bitfields & checksum verify/repair + offline Kaitai Struct (`.ksy`) importer + container/schema integrity repair + C struct / Rust `#[repr(C, packed)]` / CSV layout exporter + two-way tree editing + `cargo-fuzz` targets | `MIT OR Apache-2.0` |
| [`nybble-app`](crates/nybble-app) | Iced 0.14 `tiny-skia` GUI + custom CPU Noto Sans Mono glyph-atlas hex grid (`1/2/4/8` grouping, virtual base address, ASCII/Latin-1/UTF-16/EBCDIC), Settings & Memory Budget profiles, Command Palette & anomaly switcher, Watch Mode, Pre-Save Integrity Checklist, Schema Manager, Diff-to-Tab, Context Menu, Split View, Histogram, Minimap, Bookmarks, Workspaces & full CLI (`-` stdin support) | `MIT OR Apache-2.0` |

### GUI Stack Choice

Nybble commits to **Iced 0.14 (`tiny-skia` CPU software renderer)** paired with a **custom CPU RGBA8 glyph-atlas hex grid** (`noto-sans-mono-bitmap`):
- Permissive licensing: Nybble's own crates are `MIT OR Apache-2.0`, and the bundled hex-grid glyphs derive from Noto Sans Mono (SIL Open Font License 1.1).
- Zero `wgpu` / Vulkan / Metal / DX12 dependency in default builds—predictable startup and crisp rendering inside VMs, containers, and RDP sessions.
- Custom 64-bit (`u64` / `f64`) virtual scrollbar avoiding `f32` coordinate precision collapse past ~13 MB.

---

## Patch Formats

Nybble supports three binary/text patch formats when exporting diffs or patching copies:

| Format | Extension | What It Does | Best For |
| :--- | :--- | :--- | :--- |
| **BPS (Verified Binary)** | `.bps` | Stores overwrites, inserts, and deletes compactly, plus CRC32 checks on the source, target, and patch itself. | **Recommended default** for sharing reliable binary patches that refuse to corrupt the wrong file. |
| **IPS (Legacy Binary)** | `.ips` | Stores simple fixed-offset overwrites (plus RLE fills) without length shifting or checksum verification; capped at 16 MiB (`0xFFFFFF`). | Compatibility with older ROM hacking and legacy firmware tools. |
| **Unified Hex (Text Diff)** | `.hexpatch` | Plain-text hunk diff listing the original (`-`) and new (`+`) hex bytes of each changed range, without surrounding context lines. | Code review, documentation, git diffs, and human inspection before applying. |

Patches are applied in memory: the patch file and the patched result may each be at most 256 MiB (for IPS, the original file too). An exported IPS or BPS patch may carry at most 64 MiB of new bytes, and a Unified Hex export at most 16 MiB of changed bytes.

---

## Keyboard Shortcuts

| Shortcut | Action |
| :--- | :--- |
| `Cmd/Ctrl+K` or `Cmd/Ctrl+Shift+P` | Command Palette & Anomaly Quick-Switcher (`!` anomalies, `@` nodes/VA, `#` tabs, `>` commands) |
| `Cmd/Ctrl+,` | Settings & Preferences modal (grid display, safety defaults, live Memory Budget profiles) |
| `Cmd/Ctrl+N` / `Cmd/Ctrl+O` / `Cmd/Ctrl+T` / `Cmd/Ctrl+W` | New Empty File / Open / Open in New Tab / Close Tab (`Ctrl+Tab` / `Ctrl+Shift+Tab` switch tabs) |
| `Cmd/Ctrl+S` / `Cmd/Ctrl+Shift+S` | Save (with optional Pre-Save Integrity Repair Checklist) / Save As |
| `Cmd/Ctrl+F` / `Cmd/Ctrl+G` / `Cmd/Ctrl+E` | Find & Replace / Go to Offset/`@VA`/Range (`0x10..0x40`, `0x10 +64`) / Select Block |
| `Cmd/Ctrl+B` / `Cmd/Ctrl+Shift+T` | Add Bookmark / Fill & Bitwise Transform |
| `Cmd/Ctrl+[` / `Cmd/Ctrl+]` (`Alt+Left` / `Alt+Right`) | Jump Back / Forward across cursor history (`Follow Pointer` via Inspector or Palette) |
| `Cmd/Ctrl+I` (or `Insert`) / `Tab` | Toggle Insert/Overwrite mode / Switch between Hex & Text columns |
| `Cmd/Ctrl+=` / `Cmd/Ctrl+-` / `Cmd/Ctrl+0` | Zoom In, Zoom Out, and Reset Hex Grid font size (`Normal` / `Medium` / `Large`) |
| `Cmd/Ctrl+Z` / `Cmd/Ctrl+Shift+Z` (`Cmd/Ctrl+Y`) | Undo / Redo (`Cmd/Ctrl+C` / `Cmd/Ctrl+V` smart Copy/Paste) |
| `F8` / `Shift+F8` | Next / Previous diff hunk in Side-by-Side Diff mode |

---

## Non-Goals

To keep startup instant, memory usage low, and maintenance sustainable, the following are explicitly **out of scope**:

- **No disassembler, decompiler, or debugger.** Nybble inspects and edits bytes; it will not embed Capstone, LLVM, or control-flow graphs. Use Ghidra, Cutter, or Binary Ninja for reverse engineering.
- **No raw physical disk forensics or live RAM dumping.** Direct volume/sector carving, RAID reconstruction, and process memory editing require elevated privileges and OS-specific drivers better served by WinHex or dedicated forensics suites.
- **No embedded scripting runtime.** Nybble will not ship a Python, Lua, or Turing-complete pattern engine inside the editor. External format support remains strictly declarative and non-executable.
- **No mandatory GPU acceleration or WebView/Electron shell.** Every view stays responsive using CPU rendering alone so Nybble works reliably in VMs, containers, older hardware, and Remote Desktop sessions.
- **No dockable IDE sprawl.** Nybble favors a calm, fixed, predictable layout over dozens of floating panels, plugin marketplaces, or hex-themed mini-apps.

---

## History

The 0.9 series is Nybble's first public release; the earlier milestones were internal development stages and were not published as separate releases. Next up: publishing to the package managers listed under [Installation](#installation).

- **v0.9 — Pre-Save Safety, Settings & Ecosystem (first public release):** Keyboard-first Command Palette & anomaly quick-switcher (`Cmd/Ctrl+K`), Pre-Save Integrity Repair Checklist, Opt-In Live Watch Mode (`--watch`), C struct / Rust `#[repr(C, packed)]` / CSV layout exporter, in-app Schema Manager & offline Kaitai Struct (`.ksy`) importer, 11 `.toml` schemas (`flac`, `dds`, `uf2`, `mbr`, `tga` added), whole-file hashing, Diff-to-Tab, right-click Context Menu, New Empty File tabs (`Cmd/Ctrl+N`), persistent Settings & Memory Budget profiles (`Cmd/Ctrl+,`), `Select Block`, jump Back/Forward history, `Follow Pointer`, font zoom, session restore, Revert to Saved, linear-time Regex search, and `xxd` / Markdown hex dump export.

<details>
<summary><strong>Earlier milestones: v0.1 – v0.8</strong></summary>

- **v0.1 — Daily-Driver Baseline:** Piece table + 64 KiB LRU cache, CPU RGBA8 software grid, SIMD search, 5 built-in parsers.
- **v0.2 — Declarative Format Expansion:** Non-Turing-complete TOML schema engine + SQLite, MP4, PDF, and WAV parsers + hover breadcrumbs.
- **v0.3 — Binary Diff & Patch Export:** Side-by-side sync-scroll diff view + IPS/BPS/Unified-Hex patch export and undoable import.
- **v0.4 — Distribution & Platform Polish:** Native `.app`/`.dmg`, `.AppImage`/`.desktop`, `.msi`/`.zip`, icons, package-manager manifests, and patch/diff fuzzing.
- **v0.5 — Themes & Daily-Driver Polish:** Dark / Light / High-Contrast themes, persistent config & auto-loaded user schemas, dirty-byte & bookmark overlays, wildcard hex search & replace/replace-all, editable Data Inspector, selection SHA-256/CRC32/entropy stats, and focus-triggered external reload banner.
- **v0.6 — Ecosystem Depth & Headless CLI Power:** Scriptable headless CLI subcommands (`inspect`, `diff`, `patch`, `validate-schema`), expanded zero-config parsers (WASM, PCAP/PCAPNG, TAR, GZIP, Zstd, JPEG, WebP, GIF), an opt-in Protobuf parser, bundled schema pack (`ico`, `midi`, `ogg`, `nes`), and multi-file tabs (`Cmd/Ctrl+T`, `Cmd/Ctrl+W`, `Ctrl+Tab`).
- **v0.7 — Deep Inspection, Transforms & Visual Orientation:** Rich Data Inspector (`f16`, timestamps, UUID/GUID, ULEB128/SLEB128, RGBA swatch, bit toggles), clickable Find-All & Strings drawers, typed numeric/UTF-16 search, Fill & bitwise transforms, BLAKE3/SHA-512/SHA-1/MD5/Adler-32/custom CRC, 256-bin Histogram & Overview Minimap, `1/2/4/8` byte grouping, VA rebasing, file tools, schema bitfields/checksums/two-way tree editing, and CI diff gates.
- **v0.8 — Power-User Workflows & Pipeline Polish:** Persistent colored range bookmarks, `.nybble-workspace.toml` sessions, Diff Hunk drawer with selective merge, Dual-Pane Split View, multi-language/Intel HEX/S-Record/Base64 smart copy/paste, selectable encodings, and `hash` / `search` / `strings` / `slice` / `split` / `concat` CLI pipelines with `-` stdin support.

</details>

---

## Project Links & Docs

- [Changelog](CHANGELOG.md) — Release notes starting at `v0.9.0`
- [Benchmarks & Headless Verification](docs/benchmarks.md) — 10 GiB I/O, CPU rasterizer FPS, and memory footprint measurements
- [Schema Reference](docs/schema-reference.md) — The declarative `.toml` schema language: keys, field kinds, detection rules, limits, and testing
- [Screenshot Generator](scripts/generate-screenshots.py) — Reproducible script to capture README screenshots via `tiny-skia` (needs Pillow; see [CONTRIBUTING](CONTRIBUTING.md#regenerating-readme-screenshots))
- [Contributing Guide](CONTRIBUTING.md) — Build instructions, architecture rules, and adding `.toml` / `.ksy` schemas
- [Security Policy](SECURITY.md) — How to report vulnerabilities privately

## License

Dual-licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT License](LICENSE-MIT), at your option.

Release archives also include `THIRD-PARTY-NOTICES.txt` with the licenses and notices of the bundled third-party crates and fonts. Contributions are accepted under the same dual license; see [CONTRIBUTING.md](CONTRIBUTING.md#licensing).
