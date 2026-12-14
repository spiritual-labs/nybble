# Contributing to Nybble

Thank you for your interest in contributing to **Nybble**! Every contribution—from bug fixes and new declarative `.toml` format schemas to documentation and fuzzing improvements—is welcome.

## Project Principles

To keep Nybble fast, safe, and portable across VMs, containers, and Remote Desktop sessions, all pull requests should preserve these invariants:

1. **Pure Safe Rust (`#![forbid(unsafe_code)]`)**: All workspace crates (`nybble-core`, `nybble-formats`, `nybble-app`) forbid `unsafe` code and compile cleanly with `clippy::all` denied as warnings.
2. **CPU-Only Default Rendering**: Do not introduce a mandatory `wgpu`, Vulkan, Metal, or DirectX dependency in default builds (`cargo tree -p nybble-app` must remain free of `wgpu`).
3. **Non-Turing-Complete Extensions**: Format schemas in `schemas/` are strictly declarative `.toml` definitions. Nybble does not embed a scripting VM or arbitrary code execution inside schemas.
4. **Minimal Dependencies**: Prefer lean, permissive (`MIT OR Apache-2.0`-compatible) implementations before adding new crates.

## Local Development Setup

- **Rust toolchain**: `rustc >= 1.92` (Rust 2024 edition) with `rustfmt` and `clippy`.
- **Linux GUI build dependencies** (Ubuntu/Debian):
  ```bash
  sudo apt-get install -y libxkbcommon-dev libwayland-dev libx11-dev libxcursor-dev libxrandr-dev libxi-dev pkg-config
  ```

## Pre-PR Verification Checklist

Please run these checks locally before opening a pull request (matching [.github/workflows/ci.yml](.github/workflows/ci.yml)):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run --release -p nybble-app -- --headless-check
cargo run --release -p nybble-app -- validate-schema schemas/
python3 scripts/render-manifests.py --check
```

On Unix/macOS, also confirm no GPU backend crept into the default dependency tree:

```bash
! cargo tree -p nybble-app | grep -qi wgpu
```

## Contributing a Format Schema (`.toml` or `.ksy`)

1. Author a declarative schema in `schemas/<format>.toml`, or convert an existing Kaitai Struct spec offline using:
   ```bash
   cargo run -p nybble-app -- import-ksy my_format.ksy -o schemas/my_format.toml
   ```
2. Validate your schema:
   ```bash
   cargo run -p nybble-app -- validate-schema schemas/
   ```
3. Add a synthetic parsing test in `crates/nybble-formats/tests/parsers.rs` covering magic/extension matching and root fields.
4. Update `packaging/windows/nybble.wxs` if adding a new bundled schema to `schemas/` so Windows MSI builds include it.

## Licensing

By contributing to Nybble, you agree that your contributions will be dual-licensed under the terms of both the **Apache License, Version 2.0** ([LICENSE-APACHE](LICENSE-APACHE)) and the **MIT License** ([LICENSE-MIT](LICENSE-MIT)), at the user's option.
