# Security Policy

## Supported Versions

Security fixes are released as patch versions of the latest 0.9.x release.

| Version | Supported |
| :--- | :--- |
| `0.9.x` | Yes |
| `< 0.9` | No |

## Architectural Defenses

Nybble regularly opens untrusted binaries, archives, firmware images, patches, workspace files, and external schema specifications. By design:

- All workspace crates (`nybble-core`, `nybble-formats`, `nybble-app`) enforce `#![forbid(unsafe_code)]`.
- Format parsers, the schema engine, the `.ksy` importer, regex search, and patch decoders check bounds and cap nesting depth, input sizes, and allocations.
- Format parsers, the schema engine, the `.ksy` importer, and the diff/patch decoders are fuzzed with `cargo-fuzz` targets in `crates/nybble-formats/fuzz` and `crates/nybble-core/fuzz`. Any panic, hang, or runaway allocation on crafted input is treated as a security bug.
- Declarative `.toml` and imported `.ksy` schemas are non-Turing-complete and contain no executable code.
- The CLI's text output shows control characters, Unicode bidirectional controls and marks, zero-width and other invisible formatting characters, and the line and paragraph separators in text taken from files (names, strings, paths) as visible `\u{..}` escapes, and `--json` output writes them as JSON escapes (`\b`, `\t`, `\n`, `\f`, `\r`, or `\uXXXX`). CSV exports escape the same characters and put a `'` before text that a spreadsheet could read as a formula, C and Rust exports escape them in comments, and `diff --markdown` reports escape them too and keep text taken from files inside its code spans and table cells.
- Workspace files are treated as untrusted: Nybble refuses one larger than 2 MiB, opens at most 64 of its tabs, loads at most 10,000 of its bookmarks, resolves its relative paths against its own folder, and opens a file writable only when the workspace says so. Files the GUI opens as documents (File > Open, recent files, drag and drop, new tabs, `nybble <path>`) or as diff targets, workspace files, and the files a workspace lists must be regular files: FIFOs, sockets, devices, and directories are refused. `nybble diff` and the other commands that read binary files also accept pipes and devices, and read at most 256 MiB of each into memory; only `nybble concat` copies them to its output file without a limit.
- Saves and output files are written to a temporary file that then replaces the destination, except for the in-place saves and the Schema Manager's schema files listed under [Known Limitations](#known-limitations). A save fails if it finds that the opened file was changed on disk, instead of mixing old and new contents; [Known Limitations](#known-limitations) describes the changes it can miss. On Unix, outputs are not written through a symbolic link that another user could have placed to redirect them, a file with other hard links is never replaced, and a replaced file keeps its owner and group as far as the process may set them, and its mode, except that the set-user-ID bit is dropped when the owner cannot be kept and the set-group-ID bit when the group cannot be kept.

## Known Limitations

- Symbolic links are checked before an output is written. A directory or link on the way that another user replaces with a link of theirs while the output is being written is still followed.
- The link checks go by a link's owner and link count, which a rename keeps. A link that passes them, in a directory that another user can write and that either has no sticky bit or belongs to that user, can be renamed by that user to the name of the output, or of a directory on the way to it, and is then followed.
- The link, hard-link, and owner handling is Unix-only. On Windows, an output, or a save that replaces the file, replaces a symbolic link at its path instead of writing through it; directory links and junctions on the way are followed without checks; other hard links to a replaced file are not detected and keep the old contents; and the new file keeps only the read-only attribute of the file it replaces.
- A save or output that replaces a file does not keep the file's extended attributes or ACLs.
- On Unix, saves and the external-change checks tell files apart by device and inode number. On Windows they compare length, modification time, and creation time (the external-change check also hashes the first and last 4 KiB of the file at the path), so a replacement that matches the original in all of these goes unnoticed. A rewrite in place that keeps the length of the open file and restores its modification time is noticed on Unix only if it changes bytes that Nybble holds in its page cache, which are compared with the file once its status-change time changes; otherwise the bytes Nybble has not cached are read from the file as it is now. On Windows a save does not notice such a rewrite and can then write bytes read before the rewrite together with bytes read after it; the external-change check notices it only if it changes the first or last 4 KiB.
- A save checks for changes by other programs before it writes to the file or replaces it. A change that another program makes after that check can be lost.
- Edits that only overwrite bytes are written into the file in place, not atomically, when it is 64 MiB or larger, when it has other hard links (Unix), or when Nybble is not permitted to create a temporary file in its folder. A crash or power loss during such a save can leave some of the edits written and others not. If there are more than 10,000 edits, the unedited bytes between those less than 4 KiB apart are written back as well.
- The schemas that the Schema Manager installs, imports from `.ksy`, or creates are written straight into the `schemas/` folder of the config directory, without a temporary file or the link checks: a write that is cut short can leave a partial file, and a symbolic link at the file's path is followed.
- The GUI shows text taken from files, such as structure node names and values, as it is: it does not escape control characters or Unicode bidirectional controls the way the CLI's text output does.
- Insert File at Cursor, Apply Patch File, Load Custom Schema, and the Schema Manager's `.toml` install and `.ksy` import read whatever path is chosen, FIFOs and devices included, up to their size limits, and the GUI waits while they read: choosing a FIFO that has no writer makes it wait until one appears.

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
