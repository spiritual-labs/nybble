# Nybble Benchmarks & Software-Renderer Verification

## Test Environment

- **OS:** Darwin 27.2.0 (`arm64`)
- **CPU:** Apple M4 Pro
- **RAM:** 48 GiB (`51539607552` bytes)
- **Nybble version:** `0.9.0` (the exact commit that was measured was not recorded; when you update these numbers, note `git rev-parse --short HEAD` here)
- **Toolchain:** `rustc 1.97.1` / `cargo 1.97.1` (`--release`, thin LTO, stripped symbols)
- **GUI / Renderer Stack:** Iced `0.14` (`tiny-skia` software backend only; zero `wgpu` dependency verified via `cargo tree -p nybble-app`)
- **Release Binary Size (`target/release/nybble`):** `6.5M`

---

## Measured Results

Reproduced via `./target/release/nybble --benchmark` and `/usr/bin/time -l ./target/release/nybble --headless-check` (macOS/BSD `time`; with GNU `time` on Linux use `/usr/bin/time -v`):

| Metric | Measured Result | Target / Notes |
| :--- | :--- | :--- |
| **10 GiB sparse file open** | **0.030 ms mean / 0.149 ms p99** | Target `< 50 ms` (10 iterations via `Document::open`) |
| **Cold 4 KiB read @ 5 GiB** | **55.3 us** | Stateless `FileExt::read_at` populating 64 KiB LRU page |
| **Warm 4 KiB read @ 5 GiB** | **0.08 us** | 1,000-iteration LRU cache hit average |
| **60×16 CPU RGBA8 grid `1x` (`622x1232`)** | **1.175 ms mean / 1.475 ms p99** | ~851 FPS CPU rasterization ceiling (200 frames, `Size16` Noto Sans Mono + spans + cursor + selection) |
| **60×16 CPU RGBA8 grid `2x` HiDPI (`1244x2464`)** | **4.434 ms mean / 5.457 ms p99** | ~226 FPS CPU rasterization ceiling (200 frames, `Size32` Noto Sans Mono + spans + cursor + selection) |
| **Self-binary (Mach-O) sniff + parse + top expand** | **0.083 ms** (`32` nodes) | Zero-config `nybble-formats` top-level parse + root node expansion |
| **Streaming SIMD search (64 MiB)** | **8.44 GiB/s** (`7.40 ms`) | `memchr::memmem` chunked search with overlap tail |
| **Aligned streaming diff (16 MiB)** | **4.95 GiB/s** (`3.16 ms`) | 256 KiB chunked comparison, `O(1)` memory |
| **BPS patch export + apply (1 MiB)** | **9.54 ms** (`72 B` patch) | Mixed overwrite + insert roundtrip with CRC32 validation |
| **Pure-Rust BLAKE3 hash (16 MiB)** | **1.01 GiB/s** (`15.54 ms`) | Single-threaded `#![forbid(unsafe_code)]` streaming Merkle hasher |
| **Full selection stats + histogram (16 MiB)** | **337.46 ms** (`0.05 GiB/s`) | CRC32/32C/16/64 + Adler-32 + MD5 + SHA-1 + SHA-256 + SHA-512 + BLAKE3 + entropy + 256-bin histogram |
| **Streaming strings extractor (16 MiB)** | **0.27 GiB/s** (`57.55 ms`, `4096 hits`) | Chunked ASCII + UTF-16LE extractor over periodic strings |
| **10 GiB minimap sampling (`256 buckets × 4 KiB`)** | **5.52 ms** | Sparse overview entropy & byte-class profile across 10 GiB file |
| **Headless 10 GiB check (`--headless-check`)** | **0.03 s wall, ~35.5 MiB max RSS (`37,257,216` B), ~29.5 MiB peak footprint (`30,966,264` B)** | Creates 10 GiB sparse PNG-headed file, parses, scrubs 0 / 5 GiB / EOF, rasterizes & hit-tests `1x` + `2x` HiDPI grids |

---

## Cross-Platform Verification Matrix

| Target | Packaging / Installer | CPU Software Verification |
| :--- | :--- | :--- |
| **macOS (`aarch64` / universal)** | `scripts/package-macos.sh` → `.app`, `.dmg`, `.tar.gz` | Locally verified (`macos/aarch64`, zero `wgpu`, `codesign --verify` + bundled `--headless-check`) & CI `macos-latest` |
| **Linux (`x86_64`)** | `scripts/package-linux.sh` → `.tar.gz`, `Nybble.AppDir` / `.AppImage`, `.desktop`, `.metainfo.xml` | Automated CI (`ubuntu-latest`, GPU-less runner) running `--headless-check` & `--benchmark` |
| **Windows (`x86_64`)** | `scripts/package-windows.ps1` → `.zip`, WiX `.msi` (`nybble.wxs`), `.rc` icon | Automated CI (`windows-latest`) running lints, tests, zero-`wgpu` check, and packaging |

---

## Methodology

1. **Zero-GPU Dependency Check**
   ```bash
   cargo tree -p nybble-app | grep -i wgpu
   ```
   Returns no matches in default builds (`nybble-app` disables Iced default `wgpu` feature and uses `tiny-skia` exclusively).

2. **Headless Software-Rendering & 10 GiB Verification**
   ```bash
   /usr/bin/time -l ./target/release/nybble --headless-check   # macOS / BSD
   /usr/bin/time -v ./target/release/nybble --headless-check   # Linux (GNU time)
   ```
   Verifies instant 10 GiB sparse-file opening, `nybble-formats` PNG sniffing and region spans, `VirtualScrollMath` 64-bit thumb positioning (`0x0`, `5 GiB`, `EOF - 60 rows`), CPU RGBA8 frame rendering at both `1x` (`622x1232`) and `2x` HiDPI (`1244x2464`), and logical-coordinate pointer hit-testing.

3. **Benchmark Suite**
   ```bash
   ./target/release/nybble --benchmark
   ```
   Measures 10-iteration open latency, cold and warm 4 KiB reads at 5 GiB (each cold read fills a 64 KiB LRU page), 200-frame `1x` and `2x` HiDPI CPU grid rasterization, Mach-O/ELF/PE self-binary parsing, 64 MiB streaming search throughput, 16 MiB aligned streaming diff throughput, and 1 MiB BPS patch roundtrip latency.
