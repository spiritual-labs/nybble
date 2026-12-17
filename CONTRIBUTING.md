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
- **Minimum supported Rust version**: CI checks the workspace with Rust 1.92 (`rust-version` in [`Cargo.toml`](Cargo.toml)). Avoid newer language features and std APIs, or bump `rust-version` deliberately in the same pull request.

## Pre-PR Verification Checklist

Please run these checks locally before opening a pull request; [CI](.github/workflows/ci.yml) runs them too:

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo run --release --locked -p nybble-app -- --headless-check
cargo run --release --locked -p nybble-app -- validate-schema schemas/
python3 scripts/render-manifests.py --check
bash scripts/check-versions.sh
```

On Windows, the test checks that create 10 GiB files are skipped unless `NYBBLE_BIG_FILE_TESTS=1` is set, because those files are not sparse on NTFS and each one writes about 10 GiB; CI sets it.

On Unix/macOS, also confirm no GPU backend crept into the default dependency tree (this fails, as in CI, if `cargo tree` itself fails):

```bash
tree="$(cargo tree -p nybble-app --locked)" && ! grep -qi wgpu <<<"$tree"
```

If you change dependencies, also check advisories, licenses, bans, and sources (`deny.toml`) with the cargo-deny version CI uses (it needs Rust 1.95 or newer):

```bash
cargo install cargo-deny --locked --version 0.22.3
cargo deny --locked check
```

CI also checks `scripts/*.sh` with `bash -n` and `shellcheck`, parses the PowerShell scripts, compiles `scripts/*.py`, and validates the desktop entry and AppStream metainfo in `packaging/linux/` with `desktop-file-validate` and `appstreamcli validate --no-net`.

## Contributing a Format Schema (`.toml` or `.ksy`)

1. Author a declarative schema in `schemas/<format>.toml` (the [schema reference](docs/schema-reference.md) describes the language and how to test a schema), or convert an existing Kaitai Struct spec offline using:
   ```bash
   cargo run -p nybble-app -- import-ksy my_format.ksy -o schemas/my_format.toml
   ```
2. Validate your schema:
   ```bash
   cargo run -p nybble-app -- validate-schema schemas/
   ```
3. Add a synthetic parsing test in `crates/nybble-formats/tests/parsers.rs` covering magic/extension matching and root fields.
4. Add the file name to the `embed_schemas!` list in `crates/nybble-app/src/builtin_schemas.rs`, which compiles the schemas into `nybble` as built-in schemas. Keep the list in file-name order: a test checks that it names every `schemas/*.toml` file.
5. Update `packaging/windows/nybble.wxs` if adding a new bundled schema to `schemas/` so Windows MSI builds include it.

**Schemas based on someone else's spec:** if a schema is converted from, or based on, a third-party specification (for example a `.ksy` file from the Kaitai Struct format gallery), give the upstream URL and its license in the pull request, and keep both as comments at the top of the `.toml`. `import-ksy` copies `meta.license`, `meta.xref` and copyright lines into such comments and warns when the license is missing or not one it knows to be compatible; add the upstream URL by hand. Only specs under a license compatible with `MIT OR Apache-2.0` can be accepted, for example CC0-1.0, MIT, Apache-2.0, BSD-2-Clause, BSD-3-Clause, or the Unlicense.

## Fuzzing

Format parsers, the schema engine, the `.ksy` importer, and the diff/patch decoders have [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz) targets in `crates/nybble-formats/fuzz` and `crates/nybble-core/fuzz`. They need a nightly toolchain:

```bash
cargo install cargo-fuzz --locked
cd crates/nybble-formats
cargo +nightly fuzz list
mkdir -p fuzz/corpus/fuzz_ksy
cargo +nightly fuzz run fuzz_ksy fuzz/corpus/fuzz_ksy fuzz/seeds/ksy
```

Pass a scratch corpus directory first: libFuzzer writes new inputs into the first directory it is given, and `fuzz/seeds/` holds the checked-in seeds. If a crafted input crashes a target, minimize it with `cargo +nightly fuzz tmin <target> <artifact>` and report it privately as described in [SECURITY.md](SECURITY.md).

## Release Builds

Tagged releases are built by [CI](.github/workflows/ci.yml); [RELEASING.md](RELEASING.md) describes how to cut one. Linux binaries are linked against a **glibc 2.28** baseline with [`cargo-zigbuild`](https://github.com/rust-cross/cargo-zigbuild), so they run on any distribution with glibc 2.28 or newer, whatever glibc the build machine has. To reproduce the Linux bundle locally, install the pinned `cargo-about`, which the script uses to generate `THIRD-PARTY-NOTICES.txt` before it builds anything, and, inside a Python virtual environment, the pinned `cargo-zigbuild` and Zig:

```bash
cargo install --locked --version 0.9.3 --features cli cargo-about
python3 -m pip install --require-hashes -r scripts/requirements-release-linux.txt
./scripts/package-linux.sh --glibc 2.28 --out-dir dist
```

With `--glibc`, the script reads the binary's glibc symbol versions with `objdump` (from binutils) and fails if it needs a newer glibc than the baseline. Without it, the script uses your normal toolchain and the binary requires your machine's glibc. The `.AppImage` is only produced when `appimagetool` is on `PATH`.

## Regenerating README Screenshots

The images in `docs/screenshots/` are rendered headlessly by the same `tiny-skia` CPU renderer the app uses, so no display is needed. The script needs [Pillow](https://pypi.org/project/pillow/) 9.1 or newer (install it inside a Python virtual environment):

```bash
python3 -m pip install pillow
python3 scripts/generate-screenshots.py
```

It runs the ignored `render_readme_screenshots` test (`cargo test --release -p nybble-app render_readme_screenshots -- --ignored --nocapture`) and overwrites the PNGs in `docs/screenshots/`. Shortcut labels follow the platform you render on (`Cmd` on macOS, `Ctrl` elsewhere), and the committed images were rendered on macOS, so review the new images before committing them.

## Licensing

Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in Nybble by you, as defined in the Apache-2.0 license, shall be dual licensed under the [MIT License](LICENSE-MIT) or the [Apache License, Version 2.0](LICENSE-APACHE), at the licensee's option, without any additional terms or conditions.

Only submit code, schemas, and assets that you wrote yourself or that are available under a license compatible with `MIT OR Apache-2.0`, and identify the source and license of any third-party material in your pull request.
