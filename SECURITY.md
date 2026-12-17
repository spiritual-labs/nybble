# Security Policy

## Supported Versions

Security fixes are released as patch versions of the latest 0.9.x release.

| Version | Supported |
| :--- | :--- |
| `0.9.x` | Yes |
| `< 0.9` | No |

## Architectural Defenses

Nybble regularly opens untrusted binaries, archives, firmware images, patches, and external schema specifications. By design:

- All workspace crates (`nybble-core`, `nybble-formats`, `nybble-app`) enforce `#![forbid(unsafe_code)]`.
- Format parsers, the schema engine, the `.ksy` importer, regex search, and patch decoders check bounds and cap nesting depth, input sizes, and allocations.
- Format parsers, the schema engine, the `.ksy` importer, and the diff/patch decoders are fuzzed with `cargo-fuzz` targets in `crates/nybble-formats/fuzz` and `crates/nybble-core/fuzz`. Any panic, hang, or runaway allocation on crafted input is treated as a security bug.
- Declarative `.toml` and imported `.ksy` schemas are non-Turing-complete and contain no executable code.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities (such as parser panics/OOM DoS on crafted files, path traversal in schema/patch/workspace handling, or integrity bypasses) through public GitHub issues.

Instead, report them privately through GitHub's **private vulnerability reporting**:

- https://github.com/spiritual-labs/nybble/security/advisories/new

If that form is not available to you, open a public issue that only asks for a private contact. Leave out every detail of the problem, including files and affected components; we will reply with a private way to send the report.

Please include:
- A minimal proof-of-concept file or reproduction steps (or hex dump) if applicable.
- Affected crate, platform, and version (`nybble --version`).
- Expected vs. observed behavior.

We aim to acknowledge reports within 72 hours and coordinate a fix and advisory before public disclosure.
