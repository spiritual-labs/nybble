use std::path::PathBuf;

use clap::{Parser, Subcommand};

/// Nybble — Fast, lightweight hex editor with zero-config format parsing.
#[derive(Debug, Parser)]
#[command(
    name = "nybble",
    version,
    about = "Nybble — Fast, lightweight hex editor with zero-config format parsing."
)]
pub struct Cli {
    /// Headless scripting subcommands (`inspect`, `diff`, `patch`, `validate-schema`, `slice`, `split`, `concat`, `hash`, `search`, `strings`).
    #[command(subcommand)]
    pub command: Option<Command>,

    /// One or more files to open as tabs on startup.
    pub files: Vec<PathBuf>,

    /// Initial byte offset (supports hex `0x100`, decimal `256`, virtual `@0x1000`, or relative `+16`/`-16`).
    #[arg(long, value_name = "OFFSET", allow_hyphen_values = true)]
    pub offset: Option<String>,

    /// Open file(s) in read-only mode.
    #[arg(long)]
    pub read_only: bool,

    /// Watch the active file for external rebuilds and auto-reload with build-delta summary.
    #[arg(long)]
    pub watch: bool,

    /// Bytes displayed per row (8, 16, or 32; defaults to config or 16).
    #[arg(long, value_parser = parse_bytes_per_row)]
    pub bytes_per_row: Option<usize>,

    /// Byte grouping in the hex grid (1, 2, 4, or 8; defaults to config or 1).
    #[arg(long, value_parser = parse_byte_group)]
    pub group: Option<usize>,

    /// Virtual base address added to offset labels (supports `0x...` or decimal).
    #[arg(long, value_name = "ADDR")]
    pub base_address: Option<String>,

    /// Path to a declarative `.toml` schema file or directory of schemas.
    #[arg(long, value_name = "PATH")]
    pub schema: Option<PathBuf>,

    /// Explicit built-in format parser override (e.g. `protobuf`, `wasm`, `elf`).
    #[arg(long, value_name = "FORMAT")]
    pub format: Option<String>,

    /// Open a second file for side-by-side binary comparison.
    #[arg(long, value_name = "FILE")]
    pub diff: Option<PathBuf>,

    /// Open a saved portable `.nybble-workspace.toml` session file.
    #[arg(long, value_name = "PATH")]
    pub workspace: Option<PathBuf>,

    /// Validate a declarative `.toml` schema file or directory of schemas, then exit.
    #[arg(long, value_name = "PATH")]
    pub validate_schema: Option<PathBuf>,

    /// Run headless software-rendering and 10 GiB sparse-file verification, then exit.
    #[arg(long)]
    pub headless_check: bool,

    /// Run performance benchmark suite and print measured results, then exit.
    #[arg(long)]
    pub benchmark: bool,
}

/// Scriptable headless CLI subcommands.
#[derive(Debug, Subcommand, PartialEq, Eq)]
pub enum Command {
    /// Inspect binary container headers and structure tree to stdout.
    Inspect {
        /// Input binary file path (supports '-' for stdin).
        file: PathBuf,
        /// Emit machine-readable JSON instead of indented text.
        #[arg(long)]
        json: bool,
        /// Declarative `.toml` schema file or directory override.
        #[arg(long, value_name = "PATH")]
        schema: Option<PathBuf>,
        /// Explicit built-in parser override (e.g. `protobuf`, `wasm`, `pcap`).
        #[arg(long, value_name = "FORMAT")]
        format: Option<String>,
        /// Maximum lazy expansion depth (0 = top-level only, default 2, max 8).
        #[arg(long, default_value_t = 2)]
        depth: usize,
        /// Export parsed layout or schema instead of text (`c`, `rust`, or `csv`).
        #[arg(long, value_name = "FORMAT")]
        export: Option<String>,
    },
    /// Compare two binary files headlessly and optionally export a patch.
    Diff {
        /// Base / left binary file path (`-` reads stdin).
        left: PathBuf,
        /// Target / right binary file path (`-` reads stdin).
        right: PathBuf,
        /// Comparison algorithm (`auto`, `aligned`, or `structural`).
        #[arg(long, default_value = "auto")]
        mode: String,
        /// Export differing hunks as a patch file: `.bps` (recommended verified binary), `.ips` (legacy <=16 MiB overwrite), or `.hexpatch` (readable text hex diff).
        #[arg(long, value_name = "PATH")]
        export: Option<PathBuf>,
        /// Patch format override: `bps` (recommended verified binary), `ips` (legacy <=16 MiB overwrite), or `hex` (readable text diff).
        #[arg(long, value_name = "FMT")]
        format: Option<String>,
        /// Emit machine-readable JSON summary and hunks.
        #[arg(long)]
        json: bool,
        /// Emit a GitHub-flavored Markdown diff report.
        #[arg(long)]
        markdown: bool,
        /// Optional declarative `.toml` schema file or directory for section attribution.
        #[arg(long, value_name = "PATH")]
        schema: Option<PathBuf>,
        /// Attribute changed byte counts to parsed container/schema sections.
        #[arg(long)]
        attribute_sections: bool,
        /// Fail with non-zero exit status if differing bytes exceed this budget.
        #[arg(long, value_name = "BYTES")]
        max_delta_bytes: Option<u64>,
        /// Compare extracted ASCII and UTF-16LE strings across both binaries.
        #[arg(long)]
        diff_strings: bool,
        /// Minimum character length when `--diff-strings` is enabled.
        #[arg(long, default_value_t = 4)]
        min_string_len: usize,
    },
    /// Apply a BPS (verified binary), IPS (legacy <=16 MiB), or Unified-Hex (readable text) patch to a base file.
    Patch {
        /// Original base binary file path (`-` reads stdin).
        base: PathBuf,
        /// Patch file path (`.bps` verified binary, `.ips` legacy overwrite, or `.hexpatch`/`.patch` readable text diff).
        patch: PathBuf,
        /// Output binary file path.
        #[arg(short = 'o', long = "output", value_name = "PATH")]
        output: PathBuf,
        /// Patch format override: `bps` (recommended verified binary), `ips` (legacy <=16 MiB overwrite), or `hex` (readable text diff).
        #[arg(long, value_name = "FMT")]
        format: Option<String>,
    },
    /// Validate a declarative `.toml` schema file or directory of schemas.
    ValidateSchema {
        /// Path to `.toml` file or directory of `.toml` schemas.
        path: PathBuf,
    },
    /// Extract a byte range `[offset, offset + length)` to a new file.
    Slice {
        /// Input binary file path (supports '-' for stdin).
        file: PathBuf,
        /// Starting byte offset (`0x...` or decimal).
        #[arg(long, value_name = "OFFSET")]
        offset: String,
        /// Number of bytes to copy.
        #[arg(long, value_name = "LEN")]
        length: String,
        /// Output binary file path.
        #[arg(short = 'o', long = "output", value_name = "PATH")]
        output: PathBuf,
    },
    /// Split a binary file into fixed-size `.partNNN` chunks.
    Split {
        /// Input binary file path (supports '-' for stdin).
        file: PathBuf,
        /// Chunk size in bytes (`0x...` or decimal, or `K`/`M` suffix).
        #[arg(long, value_name = "BYTES")]
        chunk_size: String,
        /// Output directory for chunk files.
        #[arg(long, value_name = "DIR")]
        out_dir: PathBuf,
        /// Filename prefix (defaults to input file name).
        #[arg(long, value_name = "PREFIX")]
        prefix: Option<String>,
    },
    /// Concatenate multiple binary files sequentially into a single output file.
    Concat {
        /// Output binary file path.
        #[arg(short = 'o', long = "output", value_name = "PATH")]
        output: PathBuf,
        /// Input binary files in concatenation order.
        #[arg(required = true)]
        inputs: Vec<PathBuf>,
    },
    /// Compute checksums, cryptographic digests, and byte statistics (supports `-` for stdin).
    Hash {
        /// Input binary file path (`-` reads stdin).
        file: PathBuf,
        /// Starting byte offset (`0x...` or decimal).
        #[arg(long, value_name = "OFFSET")]
        offset: Option<String>,
        /// Byte count to hash (defaults to end of file).
        #[arg(long, value_name = "LEN")]
        length: Option<String>,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
        /// CRC preset (`crc32`, `crc32c`, `crc16-ccitt`, `crc16-modbus`, `crc16-ibm`, `crc64-ecma`, `crc64-xz`).
        #[arg(long, value_name = "NAME")]
        crc_preset: Option<String>,
        /// Custom CRC bit width (`1..=64`).
        #[arg(long, value_name = "BITS")]
        crc_width: Option<u8>,
        /// Custom CRC polynomial (`0x...` or decimal).
        #[arg(long, value_name = "POLY")]
        crc_poly: Option<String>,
        /// Custom CRC initial value (`0x...` or decimal).
        #[arg(long, value_name = "INIT")]
        crc_init: Option<String>,
        /// Custom CRC final XOR value (`0x...` or decimal).
        #[arg(long, value_name = "XOROUT")]
        crc_xorout: Option<String>,
        /// Reflect input bytes for custom CRC.
        #[arg(long)]
        crc_refin: bool,
        /// Reflect final CRC value before XOR-out.
        #[arg(long)]
        crc_refout: bool,
    },
    /// Search a binary file or stdin for hex/wildcard, UTF-8, UTF-16, regex, or typed numeric patterns.
    Search {
        /// Input binary file path (`-` reads stdin).
        file: PathBuf,
        /// Hex pattern (`89 50 ?? 47` or `DEADBEEF`).
        #[arg(long, value_name = "PATTERN")]
        hex: Option<String>,
        /// UTF-8 string query.
        #[arg(long, value_name = "TEXT", allow_hyphen_values = true)]
        utf8: Option<String>,
        /// UTF-16 string query.
        #[arg(long, value_name = "TEXT", allow_hyphen_values = true)]
        utf16: Option<String>,
        /// Linear-time byte regular expression. Write raw bytes as `\xHH`; `.` matches a newline byte
        /// (0x0A) only after a leading `(?s)`; `(?i)` or `-i` makes ASCII letters case-insensitive;
        /// `^` and `$` anchors are not supported.
        #[arg(long, value_name = "PATTERN", allow_hyphen_values = true)]
        regex: Option<String>,
        /// Typed numeric query (`u16`, `i16`, `u32`, `i32`, `u64`, `i64`, `f16`, `f32`, `f64`).
        #[arg(long = "type", value_name = "KIND")]
        typed: Option<String>,
        /// Numeric value when using `--type`.
        #[arg(long, value_name = "VALUE", allow_hyphen_values = true)]
        value: Option<String>,
        /// Endianness for `--utf16` or `--type` (`le` or `be`).
        #[arg(long, default_value = "le")]
        endian: String,
        /// Case-insensitive matching for `--utf8`, `--utf16`, or `--regex`.
        #[arg(short = 'i', long)]
        ignore_case: bool,
        /// Maximum number of match offsets to return.
        #[arg(long, default_value_t = 1000)]
        max: usize,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
    /// Export a formatted hex dump (xxd-style plain text or Markdown table).
    Dump {
        /// Input binary file path (`-` reads stdin).
        file: PathBuf,
        /// Starting byte offset (`0x...`, decimal, or `K`/`M`/`G` suffix).
        #[arg(long, value_name = "OFFSET")]
        offset: Option<String>,
        /// Number of bytes to dump (`0x...`, decimal, or `K`/`M`/`G` suffix; defaults to EOF).
        #[arg(long, value_name = "LENGTH")]
        length: Option<String>,
        /// Bytes rendered per row (1..=64; typically 8, 16, or 32).
        #[arg(long, default_value_t = 16)]
        width: usize,
        /// Byte grouping (`1`, `2`, `4`, or `8`).
        #[arg(long, default_value_t = 1, value_parser = parse_byte_group)]
        group: usize,
        /// Displayed base address for the first emitted byte (defaults to `--offset`).
        #[arg(long, value_name = "ADDR")]
        base_address: Option<String>,
        /// Emit a GitHub-flavored Markdown table instead of xxd-style plain text.
        #[arg(long)]
        markdown: bool,
        /// Render lowercase hex digits (`a-f`).
        #[arg(long)]
        lowercase: bool,
    },
    /// Convert a Kaitai Struct (`.ksy`) specification into a Nybble declarative `.toml` schema.
    ImportKsy {
        /// Input `.ksy` YAML specification path.
        input: PathBuf,
        /// Output `.toml` schema path (writes to stdout if omitted).
        #[arg(short, long, value_name = "FILE")]
        output: Option<PathBuf>,
    },
    /// Extract printable ASCII and UTF-16 strings (supports `-` for stdin).
    Strings {
        /// Input binary file path (`-` reads stdin).
        file: PathBuf,
        /// Minimum string character length.
        #[arg(long, default_value_t = 4)]
        min_len: usize,
        /// Include printable ASCII runs.
        #[arg(long)]
        ascii: bool,
        /// Include printable UTF-16LE runs.
        #[arg(long)]
        utf16le: bool,
        /// Include printable UTF-16BE runs.
        #[arg(long)]
        utf16be: bool,
        /// Maximum extracted strings to emit.
        #[arg(long, default_value_t = 5000)]
        max: usize,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

fn parse_byte_group(raw: &str) -> Result<usize, String> {
    match raw.trim().parse::<usize>() {
        Ok(1) => Ok(1),
        Ok(2) => Ok(2),
        Ok(4) => Ok(4),
        Ok(8) => Ok(8),
        _ => Err("group must be 1, 2, 4, or 8".to_owned()),
    }
}

/// Parses an unsigned byte-count or address expression (supports `0x...`, `_`, and optional `K`/`M`/`G` suffixes).
pub fn parse_u64_arg(raw: &str) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty numeric argument".to_owned());
    }
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        let clean: String = hex.chars().filter(|&c| c != '_').collect();
        return u64::from_str_radix(&clean, 16)
            .map_err(|e| format!("invalid hex value '{raw}': {e}"));
    }
    let clean: String = trimmed.chars().filter(|&c| c != '_').collect();
    let lower = clean.to_ascii_lowercase();
    let (num_slice, mult) = if let Some(s) = lower
        .strip_suffix("kib")
        .or_else(|| lower.strip_suffix("kb"))
    {
        (&clean[..s.len()], 1024u64)
    } else if let Some(s) = lower
        .strip_suffix("mib")
        .or_else(|| lower.strip_suffix("mb"))
    {
        (&clean[..s.len()], 1024u64 * 1024)
    } else if let Some(s) = lower
        .strip_suffix("gib")
        .or_else(|| lower.strip_suffix("gb"))
    {
        (&clean[..s.len()], 1024u64 * 1024 * 1024)
    } else if let Some(s) = lower.strip_suffix('k') {
        (&clean[..s.len()], 1024u64)
    } else if let Some(s) = lower.strip_suffix('m') {
        (&clean[..s.len()], 1024u64 * 1024)
    } else if let Some(s) = lower.strip_suffix('g') {
        (&clean[..s.len()], 1024u64 * 1024 * 1024)
    } else {
        (clean.as_str(), 1u64)
    };
    let val = num_slice
        .trim()
        .parse::<u64>()
        .map_err(|e| format!("invalid integer '{raw}': {e}"))?;
    val.checked_mul(mult)
        .ok_or_else(|| format!("numeric value '{raw}' overflows u64"))
}

fn parse_bytes_per_row(raw: &str) -> Result<usize, String> {
    match raw.trim().parse::<usize>() {
        Ok(8) => Ok(8),
        Ok(16) => Ok(16),
        Ok(32) => Ok(32),
        _ => Err("bytes-per-row must be 8, 16, or 32".to_owned()),
    }
}

/// Parses an offset expression supporting hex (`0x...`), decimal, and relative `+`/`-` offsets.
pub fn parse_offset(input: &str, current: u64, file_len: u64) -> Result<u64, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("empty offset".to_owned());
    }

    let (sign, rest) = if let Some(s) = trimmed.strip_prefix('+') {
        (1i8, s.trim())
    } else if let Some(s) = trimmed.strip_prefix('-') {
        (-1i8, s.trim())
    } else {
        (0i8, trimmed)
    };

    let mag = parse_unsigned(rest)?;
    let target = match sign {
        1 => current.saturating_add(mag),
        -1 => current.saturating_sub(mag),
        _ => mag,
    };

    if file_len == 0 {
        Ok(0)
    } else {
        Ok(target.min(file_len - 1))
    }
}

fn parse_unsigned(raw: &str) -> Result<u64, String> {
    parse_u64_arg(raw)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use clap::Parser;

    use super::{Cli, Command, parse_offset};

    #[test]
    fn parses_hex_decimal_and_relative_offsets() {
        assert_eq!(parse_offset("0x100", 0, 1024).unwrap(), 256);
        assert_eq!(parse_offset("0X1A_0", 0, 1024).unwrap(), 0x1A0);
        assert_eq!(parse_offset("42", 0, 1024).unwrap(), 42);
        assert_eq!(parse_offset("+0x10", 32, 1024).unwrap(), 48);
        assert_eq!(parse_offset("-12", 32, 1024).unwrap(), 20);
        assert_eq!(parse_offset("999999", 0, 100).unwrap(), 99);
    }

    #[test]
    fn parses_diff_cli_flag_and_multiple_tabs() {
        let cli_empty = Cli::try_parse_from(["nybble"]).unwrap();
        assert!(cli_empty.command.is_none());
        assert!(cli_empty.files.is_empty());

        let cli = Cli::try_parse_from(["nybble", "a.bin", "--diff", "b.bin"]).unwrap();
        assert_eq!(cli.files, vec![PathBuf::from("a.bin")]);
        assert_eq!(cli.diff, Some(PathBuf::from("b.bin")));

        let cli_tabs =
            Cli::try_parse_from(["nybble", "a.bin", "b.bin", "--format", "protobuf"]).unwrap();
        assert_eq!(
            cli_tabs.files,
            vec![PathBuf::from("a.bin"), PathBuf::from("b.bin")]
        );
        assert_eq!(cli_tabs.format.as_deref(), Some("protobuf"));
    }

    #[test]
    fn parses_headless_subcommands() {
        let ins =
            Cli::try_parse_from(["nybble", "inspect", "a.png", "--json", "--depth", "3"]).unwrap();
        assert_eq!(
            ins.command,
            Some(Command::Inspect {
                file: PathBuf::from("a.png"),
                json: true,
                schema: None,
                format: None,
                depth: 3,
                export: None,
            })
        );

        let diff = Cli::try_parse_from([
            "nybble", "diff", "a.bin", "b.bin", "--mode", "aligned", "--export", "out.bps",
            "--json",
        ])
        .unwrap();
        assert_eq!(
            diff.command,
            Some(Command::Diff {
                left: PathBuf::from("a.bin"),
                right: PathBuf::from("b.bin"),
                mode: "aligned".to_owned(),
                export: Some(PathBuf::from("out.bps")),
                format: None,
                json: true,
                markdown: false,
                schema: None,
                attribute_sections: false,
                max_delta_bytes: None,
                diff_strings: false,
                min_string_len: 4,
            })
        );

        let diff_gate = Cli::try_parse_from([
            "nybble",
            "diff",
            "a.bin",
            "b.bin",
            "--markdown",
            "--schema",
            "schemas/",
            "--attribute-sections",
            "--max-delta-bytes",
            "64",
            "--diff-strings",
            "--min-string-len",
            "6",
        ])
        .unwrap();
        assert_eq!(
            diff_gate.command,
            Some(Command::Diff {
                left: PathBuf::from("a.bin"),
                right: PathBuf::from("b.bin"),
                mode: "auto".to_owned(),
                export: None,
                format: None,
                json: false,
                markdown: true,
                schema: Some(PathBuf::from("schemas/")),
                attribute_sections: true,
                max_delta_bytes: Some(64),
                diff_strings: true,
                min_string_len: 6,
            })
        );

        let slice = Cli::try_parse_from([
            "nybble", "slice", "a.bin", "--offset", "0x10", "--length", "32", "-o", "out.bin",
        ])
        .unwrap();
        assert_eq!(
            slice.command,
            Some(Command::Slice {
                file: PathBuf::from("a.bin"),
                offset: "0x10".to_owned(),
                length: "32".to_owned(),
                output: PathBuf::from("out.bin"),
            })
        );

        let split = Cli::try_parse_from([
            "nybble",
            "split",
            "a.bin",
            "--chunk-size",
            "4K",
            "--out-dir",
            "parts",
            "--prefix",
            "a",
        ])
        .unwrap();
        assert_eq!(
            split.command,
            Some(Command::Split {
                file: PathBuf::from("a.bin"),
                chunk_size: "4K".to_owned(),
                out_dir: PathBuf::from("parts"),
                prefix: Some("a".to_owned()),
            })
        );

        let concat =
            Cli::try_parse_from(["nybble", "concat", "-o", "joined.bin", "p1", "p2"]).unwrap();
        assert_eq!(
            concat.command,
            Some(Command::Concat {
                output: PathBuf::from("joined.bin"),
                inputs: vec![PathBuf::from("p1"), PathBuf::from("p2")],
            })
        );

        let patch = Cli::try_parse_from([
            "nybble",
            "patch",
            "base.bin",
            "out.bps",
            "-o",
            "patched.bin",
        ])
        .unwrap();
        assert_eq!(
            patch.command,
            Some(Command::Patch {
                base: PathBuf::from("base.bin"),
                patch: PathBuf::from("out.bps"),
                output: PathBuf::from("patched.bin"),
                format: None,
            })
        );

        let val = Cli::try_parse_from(["nybble", "validate-schema", "schemas/"]).unwrap();
        assert_eq!(
            val.command,
            Some(Command::ValidateSchema {
                path: PathBuf::from("schemas/"),
            })
        );

        let val_flag = Cli::try_parse_from(["nybble", "--validate-schema", "schemas/"]).unwrap();
        assert_eq!(val_flag.validate_schema, Some(PathBuf::from("schemas/")));

        // Unit suffix parsing (KB, KiB, MB, MiB, GB, spaced suffix)
        assert_eq!(super::parse_u64_arg("4KB").unwrap(), 4096);
        assert_eq!(super::parse_u64_arg("4 KB").unwrap(), 4096);
        assert_eq!(super::parse_u64_arg("2MiB").unwrap(), 2 * 1024 * 1024);
        assert_eq!(super::parse_u64_arg("1Gb").unwrap(), 1024 * 1024 * 1024);

        let ws = Cli::try_parse_from(["nybble", "--workspace", "session.toml"]).unwrap();
        assert_eq!(ws.workspace, Some(PathBuf::from("session.toml")));

        let h = Cli::try_parse_from(["nybble", "hash", "-", "--json", "--crc-preset", "crc64-xz"])
            .unwrap();
        assert!(matches!(
            h.command,
            Some(Command::Hash {
                json: true,
                crc_preset: Some(ref p),
                ..
            }) if p == "crc64-xz"
        ));

        let h_custom = Cli::try_parse_from([
            "nybble",
            "hash",
            "f.bin",
            "--crc-width",
            "16",
            "--crc-poly",
            "0x1021",
            "--crc-init",
            "0xFFFF",
            "--crc-xorout",
            "0",
            "--crc-refin",
            "--crc-refout",
        ])
        .unwrap();
        assert!(matches!(
            h_custom.command,
            Some(Command::Hash {
                crc_width: Some(16),
                crc_refin: true,
                crc_refout: true,
                ..
            })
        ));

        let s = Cli::try_parse_from([
            "nybble", "search", "f.bin", "--type", "u32", "--value", "0x1234", "--endian", "be",
        ])
        .unwrap();
        assert!(matches!(s.command, Some(Command::Search { .. })));

        let st = Cli::try_parse_from([
            "nybble",
            "strings",
            "f.bin",
            "--min-len",
            "6",
            "--ascii",
            "--utf16le",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            st.command,
            Some(Command::Strings {
                min_len: 6,
                ascii: true,
                utf16le: true,
                json: true,
                ..
            })
        ));

        // Hyphenated values for --value, --utf8, --utf16, and --offset
        let neg_val = Cli::try_parse_from([
            "nybble", "search", "f.bin", "--type", "i32", "--value", "-42",
        ])
        .unwrap();
        assert!(matches!(
            neg_val.command,
            Some(Command::Search {
                value: Some(ref v),
                ..
            }) if v == "-42"
        ));
        let neg_txt = Cli::try_parse_from(["nybble", "search", "f.bin", "--utf8", "-v"]).unwrap();
        assert!(matches!(
            neg_txt.command,
            Some(Command::Search {
                utf8: Some(ref t),
                ..
            }) if t == "-v"
        ));
        let rel_off = Cli::try_parse_from(["nybble", "f.bin", "--offset", "-16"]).unwrap();
        assert_eq!(rel_off.offset.as_deref(), Some("-16"));

        let w = Cli::try_parse_from(["nybble", "f.bin", "--watch"]).unwrap();
        assert!(w.watch);

        let ins_exp =
            Cli::try_parse_from(["nybble", "inspect", "f.bin", "--export", "rust"]).unwrap();
        assert!(matches!(
            ins_exp.command,
            Some(Command::Inspect { export: Some(ref e), .. }) if e == "rust"
        ));

        let re_srch = Cli::try_parse_from([
            "nybble",
            "search",
            "f.bin",
            "--regex",
            r"\x89PNG.{4}",
            "-i",
            "--json",
        ])
        .unwrap();
        assert!(matches!(
            re_srch.command,
            Some(Command::Search { regex: Some(ref pat), ignore_case: true, json: true, .. })
                if pat == r"\x89PNG.{4}"
        ));

        let dmp = Cli::try_parse_from([
            "nybble",
            "dump",
            "f.bin",
            "--offset",
            "0x10",
            "--length",
            "32",
            "--width",
            "8",
            "--group",
            "2",
            "--base-address",
            "0x1000",
            "--markdown",
            "--lowercase",
        ])
        .unwrap();
        assert!(matches!(
            dmp.command,
            Some(Command::Dump {
                width: 8,
                group: 2,
                markdown: true,
                lowercase: true,
                offset: Some(ref o),
                length: Some(ref l),
                base_address: Some(ref b),
                ..
            }) if o == "0x10" && l == "32" && b == "0x1000"
        ));

        let ksy =
            Cli::try_parse_from(["nybble", "import-ksy", "spec.ksy", "-o", "spec.toml"]).unwrap();
        assert!(matches!(
            ksy.command,
            Some(Command::ImportKsy {
                output: Some(_),
                ..
            })
        ));
    }
}
