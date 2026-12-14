# Security Policy

## Supported Versions

Security fixes are backported to the current release series:

| Version | Supported |
| :--- | :--- |
| `0.9.x` | Yes |
| `< 0.9` | No |

## Architectural Defenses

Nybble regularly opens untrusted binaries, archives, firmware images, patches, and external schema specifications. By design:

- All workspace crates (`nybble-core`, `nybble-formats`, `nybble-app`) enforce `#![forbid(unsafe_code)]`.
- Format parsers and patch decoders enforce strict bounds, nesting depth caps, bounded allocation limits, and panic-free error handling, backed by `cargo-fuzz` targets in `crates/nybble-core/fuzz` and `crates/nybble-formats/fuzz`.
- Declarative `.toml` and imported `.ksy` schemas are non-Turing-complete and contain no executable code.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities (such as parser panics/OOM DoS on crafted files, path traversal in schema/patch/workspace handling, or integrity bypasses) through public GitHub issues.

Instead, report them privately via **GitHub Security Advisories**:

- https://github.com/spiritual-labs/nybble/security/advisories/new

Please include:
- A minimal proof-of-concept file or reproduction steps (or hex dump) if applicable.
- Affected crate, platform, and version (`nybble --version`).
- Expected vs. observed behavior.

We aim to acknowledge reports within 72 hours and coordinate a fix and advisory before public disclosure.
