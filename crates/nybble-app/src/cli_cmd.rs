use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use nybble_core::{
    ByteSource, CompiledRegex, CoreError, CrcParams, DiffKind, DiffMode, DiffOptions, DiffResult,
    Document, Endianness, HexDumpOptions, MAX_PATCH_OUTPUT_BYTES, PatchFormat, SearchQuery,
    StringExtractOptions, TypedSearchKind, apply_patch, compute_custom_crc,
    compute_selection_stats, concatenate_files, diff_sources, export_patch_from_diff,
    extract_strings, parse_hex_wildcard_pattern, parse_typed_search_bytes, search_all_matches,
    split_file_chunks, write_hex_dump,
};
use nybble_formats::{
    FormatKind, LayoutExportFormat, ParseLimits, ParsedDocument, SchemaRegistry, SchemaSpec,
    StructureNode, export_layout, import_ksy_file, is_unsafe_text_char,
};

use crate::builtin_schemas::{append_builtin_schemas, is_builtin};
use crate::cli::parse_u64_arg;
use crate::config::{default_config_dir, user_schemas_dir};

const MAX_STDIN_CLI_BYTES: u64 = 256 * 1024 * 1024;

/// Opens the input of a command: a file, or stdin for `-`.
///
/// A pipe (`/dev/stdin`, or the `/dev/fd/63` that a shell passes for `<(command)`) or a device has
/// no length to page through, and files in `/proc` report one of 0. Paged, these would read as
/// empty files, so they are read into memory like stdin.
fn open_cli_source(path: &Path) -> Result<Document, String> {
    if path.as_os_str() == "-" {
        return read_cli_stream(std::io::stdin().lock(), "stdin");
    }
    if let Ok(meta) = std::fs::metadata(path)
        && (!meta.is_file() || meta.len() == 0)
    {
        let file = std::fs::File::open(path).map_err(|e| open_error(path, e.into()))?;
        let doc = read_cli_stream(file, &path.to_string_lossy())?;
        // A file that really is empty is still opened as one, so that it keeps its path.
        if !meta.is_file() || !doc.is_empty() {
            return Ok(doc);
        }
    }
    Document::open(path, true).map_err(|e| open_error(path, e))
}

fn open_error(path: &Path, error: CoreError) -> String {
    format!("failed to open {}: {error}", path.display())
}

/// Reads all of `stream` into memory, up to [`MAX_STDIN_CLI_BYTES`].
fn read_cli_stream(stream: impl Read, name: &str) -> Result<Document, String> {
    let mut buf = Vec::new();
    stream
        .take(MAX_STDIN_CLI_BYTES + 1)
        .read_to_end(&mut buf)
        .map_err(|e| format!("failed to read {name}: {e}"))?;
    if (buf.len() as u64) > MAX_STDIN_CLI_BYTES {
        return Err(format!(
            "{name} input exceeds {MAX_STDIN_CLI_BYTES} byte CLI cap"
        ));
    }
    Ok(Document::from_bytes(buf, true))
}

/// User schema directory for a real CLI run: `<config dir>/schemas`, where the config dir
/// honours `NYBBLE_CONFIG_DIR`. Only the `run_*` entry points read it; the public
/// `*_to_writer*` functions never do, so tests do not depend on the real config dir.
fn cli_user_schemas_dir() -> Option<PathBuf> {
    default_config_dir().map(|dir| user_schemas_dir(&dir))
}

pub fn run_inspect(
    file: &Path,
    json: bool,
    schema: Option<&Path>,
    format: Option<&str>,
    depth: usize,
    export: Option<&str>,
) -> Result<(), String> {
    let user_schemas = cli_user_schemas_dir();
    let mut out = std::io::stdout().lock();
    inspect_with_user_schemas(
        file,
        json,
        schema,
        format,
        depth,
        export,
        user_schemas.as_deref(),
        &mut out,
    )
}

#[cfg(test)]
pub fn inspect_to_writer(
    file: &Path,
    json: bool,
    schema: Option<&Path>,
    format: Option<&str>,
    depth: usize,
    out: &mut dyn Write,
) -> Result<(), String> {
    inspect_to_writer_with_export(file, json, schema, format, depth, None, out)
}

/// `nybble inspect` without a user schema dir: auto-detection uses the built-in schemas and,
/// with `schema` set to a directory, the schemas in it.
#[cfg_attr(not(test), allow(dead_code))]
pub fn inspect_to_writer_with_export(
    file: &Path,
    json: bool,
    schema: Option<&Path>,
    format: Option<&str>,
    depth: usize,
    export: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), String> {
    inspect_with_user_schemas(file, json, schema, format, depth, export, None, out)
}

/// [`inspect_to_writer_with_export`] that also auto-detects with the schemas in
/// `user_schema_dir` when `schema` is `None` (see [`parse_with_schema_resolution`]).
#[allow(clippy::too_many_arguments)]
fn inspect_with_user_schemas(
    file: &Path,
    json: bool,
    schema: Option<&Path>,
    format: Option<&str>,
    depth: usize,
    export: Option<&str>,
    user_schema_dir: Option<&Path>,
    out: &mut dyn Write,
) -> Result<(), String> {
    if format.is_some() && schema.is_some() {
        return Err("cannot specify both --format and --schema".to_owned());
    }
    if json && export.is_some() {
        return Err("cannot specify both --json and --export".to_owned());
    }
    let export_fmt = if let Some(raw) = export {
        Some(
            LayoutExportFormat::from_cli_name(raw)
                .ok_or_else(|| format!("unknown export format '{raw}'; supported: c, rust, csv"))?,
        )
    } else {
        None
    };

    let doc = open_cli_source(file)?;
    let limits = ParseLimits::default();

    let (parsed, matched_schema): (ParsedDocument, Option<MatchedSchema>) =
        if let Some(fmt_str) = format {
            let fmt = FormatKind::from_cli_name(fmt_str).ok_or_else(|| {
                format!(
                    "unknown format '{}'; supported: {}",
                    fmt_str,
                    FormatKind::supported_cli_names()
                )
            })?;
            let mut p = ParsedDocument::parse_with_format(&doc, fmt, limits);
            p.expand_to_depth(&doc, depth.min(8), 8192);
            (p, None)
        } else {
            parse_with_schema_resolution(&doc, schema, user_schema_dir, limits, depth.min(8), 8192)?
        };

    if let Some(exp_fmt) = export_fmt {
        let source_name = if file.as_os_str() == "-" {
            "stdin".to_owned()
        } else {
            file.file_name()
                .and_then(|s| s.to_str())
                .map_or_else(|| file.to_string_lossy().into_owned(), str::to_owned)
        };
        let active_schema = matched_schema.as_ref().map(|m| m.spec.as_ref());
        let rendered = export_layout(&parsed, active_schema, &source_name, exp_fmt);
        out.write_all(rendered.as_bytes())
            .map_err(|e| format!("stdout write error: {e}"))?;
        if !rendered.ends_with('\n') {
            out.write_all(b"\n")
                .map_err(|e| format!("stdout write error: {e}"))?;
        }
        return Ok(());
    }

    if json {
        write_inspect_json(file, doc.len(), &parsed, matched_schema.as_ref(), out)
            .map_err(|e| format!("stdout write error: {e}"))?;
    } else {
        writeln!(
            out,
            "File: {} ({} bytes)\nFormat: {} ({})\nNodes: {}",
            display_path(file),
            doc.len(),
            display_escape(&parsed.format_label),
            parsed.format.cli_name(),
            parsed.total_loaded_nodes()
        )
        .map_err(|e| format!("stdout write error: {e}"))?;
        // Say which schema auto-detection picked and where it came from, so a built-in match
        // is never mistaken for a user schema. `--schema FILE` names its schema already.
        if let Some(m) = &matched_schema
            && m.origin != SchemaOrigin::SchemaFile
        {
            writeln!(
                out,
                "Schema: {} ({})",
                m.spec.id.escape_debug(),
                m.origin.label()
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
        }
        if parsed.roots.is_empty() {
            writeln!(out, "  (no structured headers recognized)")
                .map_err(|e| format!("stdout write error: {e}"))?;
        } else {
            for node in &parsed.roots {
                write_tree_text(node, 0, out).map_err(|e| format!("stdout write error: {e}"))?;
            }
        }
    }
    Ok(())
}

fn write_tree_text(
    node: &StructureNode,
    indent: usize,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    let pad = "  ".repeat(indent);
    writeln!(
        out,
        "{pad}- [0x{:X}..0x{:X} ({} B)] {}: {}",
        node.offset,
        node.end_offset(),
        node.length,
        display_escape(&node.name),
        display_escape(&node.summary)
    )?;
    for child in &node.children {
        write_tree_text(child, indent + 1, out)?;
    }
    Ok(())
}

fn write_inspect_json(
    file: &Path,
    size: u64,
    parsed: &ParsedDocument,
    schema: Option<&MatchedSchema>,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    let file_str = file.to_string_lossy();
    write!(
        out,
        "{{\"file\":{},\"size\":{size},\"format\":{},\"format_id\":{},\"total_nodes\":{},",
        json_quote(&file_str),
        json_quote(&parsed.format_label),
        json_quote(parsed.format.cli_name()),
        parsed.total_loaded_nodes()
    )?;
    match schema {
        Some(m) => write!(
            out,
            "\"schema\":{{\"id\":{},\"source\":{}}},",
            json_quote(&m.spec.id),
            json_quote(m.origin.label())
        )?,
        None => out.write_all(b"\"schema\":null,")?,
    }
    out.write_all(b"\"nodes\":[")?;
    for (idx, node) in parsed.roots.iter().enumerate() {
        if idx > 0 {
            out.write_all(b",")?;
        }
        write_node_json(node, out)?;
    }
    writeln!(out, "]}}")
}

fn write_node_json(node: &StructureNode, out: &mut dyn Write) -> std::io::Result<()> {
    write!(
        out,
        "{{\"id\":{},\"name\":{},\"summary\":{},\"offset\":{},\"length\":{},\"end_offset\":{},\"depth\":{},\"color\":{},\"has_children\":{},\"children\":[",
        node.id,
        json_quote(&node.name),
        json_quote(&node.summary),
        node.offset,
        node.length,
        node.end_offset(),
        node.depth,
        json_quote(node.color.cli_name()),
        node.has_children
    )?;
    for (idx, child) in node.children.iter().enumerate() {
        if idx > 0 {
            out.write_all(b",")?;
        }
        write_node_json(child, out)?;
    }
    out.write_all(b"]}")
}

fn parse_registry_for_doc(
    doc: &Document,
    limits: ParseLimits,
    reg: &SchemaRegistry,
) -> (ParsedDocument, Option<Arc<SchemaSpec>>) {
    let parsed = ParsedDocument::parse_with_schemas_for_path(doc, doc.path(), limits, reg);
    let matched = reg.find_override_matching(doc, doc.path()).or_else(|| {
        if nybble_formats::sniff(doc) == FormatKind::Unknown {
            reg.find_matching_for_path(doc, doc.path())
        } else {
            None
        }
    });
    (parsed, matched)
}

/// Where the declarative schema behind a CLI parse came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SchemaOrigin {
    /// Compiled into the binary from the workspace `schemas/` directory.
    BuiltIn,
    /// The user schema directory (`<config dir>/schemas`).
    User,
    /// A schema in the `--schema` directory.
    SchemaDir,
    /// The `--schema` file, applied without auto-detection.
    SchemaFile,
}

impl SchemaOrigin {
    fn label(self) -> &'static str {
        match self {
            Self::BuiltIn => "built-in",
            Self::User => "user",
            Self::SchemaDir | Self::SchemaFile => "--schema",
        }
    }
}

/// The declarative schema a CLI parse used, and where it came from.
struct MatchedSchema {
    spec: Arc<SchemaSpec>,
    origin: SchemaOrigin,
}

/// Adds the built-in schemas to `reg` as fallbacks below the schemas already in it (which
/// came from `loaded`), parses `doc`, and reports which schema matched and where it came from.
fn parse_registry_with_builtins(
    doc: &Document,
    limits: ParseLimits,
    mut reg: SchemaRegistry,
    loaded: SchemaOrigin,
) -> (ParsedDocument, Option<MatchedSchema>) {
    let builtins = append_builtin_schemas(&mut reg);
    let (parsed, matched) = parse_registry_for_doc(doc, limits, &reg);
    let matched = matched.map(|spec| {
        let origin = if is_builtin(&builtins, &spec) {
            SchemaOrigin::BuiltIn
        } else {
            loaded
        };
        MatchedSchema { spec, origin }
    });
    (parsed, matched)
}

/// Parses `doc` with the schema sources the CLI uses, highest precedence first:
///
/// - `--schema FILE`: only that schema, applied to the whole file.
/// - `--schema DIR`: the schemas in DIR, then the built-in schemas. The user schema dir is
///   not read, so scripted runs do not depend on the machine's config.
/// - no `--schema`: the schemas in `user_schema_dir`, then the built-in schemas.
///
/// A built-in schema is skipped when a loaded schema has the same `id`, and auto-detection
/// tries every loaded schema, by magic and then by extension, before any built-in (see
/// [`crate::builtin_schemas`]).
fn parse_with_schema_resolution(
    doc: &Document,
    schema: Option<&Path>,
    user_schema_dir: Option<&Path>,
    limits: ParseLimits,
    depth: usize,
    max_nodes: usize,
) -> Result<(ParsedDocument, Option<MatchedSchema>), String> {
    let (mut parsed, matched) = if let Some(schema_path) = schema {
        let mut reg = SchemaRegistry::new();
        if schema_path.is_dir() {
            reg.load_dir(schema_path)
                .map_err(|e| format!("failed to load schema dir {}: {e}", schema_path.display()))?;
            parse_registry_with_builtins(doc, limits, reg, SchemaOrigin::SchemaDir)
        } else {
            let spec = reg
                .load_file(schema_path)
                .map_err(|e| format!("failed to load schema {}: {e}", schema_path.display()))?;
            let p = ParsedDocument::parse_with_schema(doc, limits, &spec);
            let origin = SchemaOrigin::SchemaFile;
            (p, Some(MatchedSchema { spec, origin }))
        }
    } else {
        let mut reg = SchemaRegistry::new();
        if let Some(udir) = user_schema_dir
            && udir.is_dir()
        {
            let (_, errors) = reg.load_dir_lenient(udir);
            warn_user_schema_errors(&errors);
        }
        parse_registry_with_builtins(doc, limits, reg, SchemaOrigin::User)
    };
    parsed.expand_to_depth(doc, depth, max_nodes);
    Ok((parsed, matched))
}

/// Prints the load errors of the user schema folder to standard error, once per run, as `diff`
/// reads the folder for each of its files. Without them, a schema that fails to load, or that is
/// past the folder's 16 MiB total, would be skipped without a word.
fn warn_user_schema_errors(errors: &[String]) {
    static WARNED: std::sync::Once = std::sync::Once::new();
    if errors.is_empty() {
        return;
    }
    WARNED.call_once(|| {
        for err in errors {
            eprintln!(
                "warning: user schema not loaded: {}",
                display_escape_multiline(err)
            );
        }
    });
}

fn parse_document_with_optional_schema(
    doc: &Document,
    schema: Option<&Path>,
    user_schema_dir: Option<&Path>,
    limits: ParseLimits,
    depth: usize,
    max_nodes: usize,
) -> Result<ParsedDocument, String> {
    parse_with_schema_resolution(doc, schema, user_schema_dir, limits, depth, max_nodes)
        .map(|(p, _)| p)
}

/// Headless CLI diff gating & analysis options.
#[derive(Debug, Clone)]
pub struct DiffCliOptions {
    pub markdown: bool,
    pub schema: Option<PathBuf>,
    pub attribute_sections: bool,
    pub max_delta_bytes: Option<u64>,
    pub diff_strings: bool,
    pub min_string_len: usize,
}

impl Default for DiffCliOptions {
    fn default() -> Self {
        Self {
            markdown: false,
            schema: None,
            attribute_sections: false,
            max_delta_bytes: None,
            diff_strings: false,
            min_string_len: 4,
        }
    }
}

pub fn run_diff(
    left: &Path,
    right: &Path,
    mode: &str,
    export: Option<&Path>,
    format: Option<&str>,
    json: bool,
    opts: DiffCliOptions,
) -> Result<(), String> {
    let user_schemas = cli_user_schemas_dir();
    let mut out = std::io::stdout().lock();
    diff_with_user_schemas(
        left,
        right,
        mode,
        export,
        format,
        json,
        opts,
        user_schemas.as_deref(),
        &mut out,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn diff_to_writer(
    left: &Path,
    right: &Path,
    mode: &str,
    export: Option<&Path>,
    format: Option<&str>,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    diff_to_writer_with_options(
        left,
        right,
        mode,
        export,
        format,
        json,
        DiffCliOptions::default(),
        out,
    )
}

/// `nybble diff` without a user schema dir: section attribution uses `opts.schema`, or else
/// the built-in schemas.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
pub fn diff_to_writer_with_options(
    left: &Path,
    right: &Path,
    mode: &str,
    export: Option<&Path>,
    format: Option<&str>,
    json: bool,
    opts: DiffCliOptions,
    out: &mut dyn Write,
) -> Result<(), String> {
    diff_with_user_schemas(left, right, mode, export, format, json, opts, None, out)
}

/// [`diff_to_writer_with_options`] that also attributes sections with the schemas in
/// `user_schema_dir` when `opts.schema` is `None` (see [`parse_with_schema_resolution`]).
#[allow(clippy::too_many_arguments)]
fn diff_with_user_schemas(
    left: &Path,
    right: &Path,
    mode: &str,
    export: Option<&Path>,
    format: Option<&str>,
    json: bool,
    opts: DiffCliOptions,
    user_schema_dir: Option<&Path>,
    out: &mut dyn Write,
) -> Result<(), String> {
    if json && opts.markdown {
        return Err("cannot specify both --json and --markdown".to_owned());
    }
    if format.is_some() && export.is_none() {
        return Err("--format requires --export <PATH>".to_owned());
    }
    let diff_mode = match mode.trim().to_ascii_lowercase().as_str() {
        "auto" => DiffMode::Auto,
        "aligned" => DiffMode::Aligned,
        "structural" => DiffMode::Structural,
        other => {
            return Err(format!(
                "unknown diff mode '{other}'; expected auto, aligned, or structural"
            ));
        }
    };

    if left.as_os_str() == "-" && right.as_os_str() == "-" {
        return Err("only one of the two files can be read from stdin (`-`)".to_owned());
    }
    // A mistyped path is reported at once, not only when the other file has been read.
    for path in [left, right].into_iter().filter(|p| p.as_os_str() != "-") {
        std::fs::metadata(path).map_err(|e| open_error(path, e.into()))?;
    }
    // Both are read at the same time: a process that writes to both, as `tee` can, only goes on
    // while both are read.
    let right_path = right.to_path_buf();
    let right_doc = std::thread::spawn(move || open_cli_source(&right_path));
    let left_doc = open_cli_source(left)?;
    let right_doc = right_doc.join().expect("the reader panicked")?;
    let cancel = AtomicBool::new(false);
    let result = diff_sources(
        &left_doc,
        &right_doc,
        DiffOptions {
            mode: diff_mode,
            ..DiffOptions::default()
        },
        &cancel,
        |_| {},
    )
    .map_err(|e| format!("diff failed: {e}"))?;

    let mut exported_info: Option<(PathBuf, PatchFormat, usize)> = None;
    if let Some(export_path) = export {
        let patch_fmt = if let Some(fmt_raw) = format {
            parse_patch_format_name(fmt_raw)?
        } else {
            PatchFormat::from_path(export_path).ok_or_else(|| {
                format!(
                    "cannot infer patch format from {}; pass --format bps|ips|hex",
                    export_path.display()
                )
            })?
        };
        let bytes = export_patch_from_diff(&left_doc, &right_doc, &result, patch_fmt, &cancel)
            .map_err(|e| format!("patch export failed: {e}"))?;
        let byte_len = bytes.len();
        write_atomic_bytes(export_path, &bytes)?;
        exported_info = Some((export_path.to_path_buf(), patch_fmt, byte_len));
    }

    let use_sections = opts.attribute_sections || opts.schema.is_some();
    let left_sections = if use_sections {
        Some(extract_attributed_sections(
            &left_doc,
            opts.schema.as_deref(),
            user_schema_dir,
        )?)
    } else {
        None
    };

    let section_deltas = left_sections
        .as_ref()
        .map(|sections| compute_section_deltas(&result, sections));

    let string_diff = if opts.diff_strings {
        let right_sections = if let Some(schema_path) = opts.schema.as_deref() {
            Some(extract_attributed_sections(
                &right_doc,
                Some(schema_path),
                user_schema_dir,
            )?)
        } else if use_sections {
            Some(extract_attributed_sections(
                &right_doc,
                None,
                user_schema_dir,
            )?)
        } else {
            None
        };
        Some(compute_string_diff(
            &left_doc,
            &right_doc,
            opts.min_string_len,
            left_sections.as_deref(),
            right_sections.as_deref(),
            &cancel,
        )?)
    } else {
        None
    };

    if json {
        write!(
            out,
            "{{\"left\":{},\"right\":{},\"left_size\":{},\"right_size\":{},\"mode\":{},\"identical\":{},\"differing_bytes\":{},\"hunk_count\":{},\"truncated\":{},\"exported_patch\":",
            json_quote(&left.to_string_lossy()),
            json_quote(&right.to_string_lossy()),
            result.left_len,
            result.right_len,
            json_quote(result.mode_used.label()),
            result.is_identical(),
            result.differing_bytes,
            result.hunks.len(),
            result.truncated,
        )
        .map_err(|e| format!("stdout write error: {e}"))?;
        if let Some((path, fmt, len)) = &exported_info {
            write!(
                out,
                "{{\"path\":{},\"format\":{},\"bytes\":{len}}}",
                json_quote(&path.to_string_lossy()),
                json_quote(fmt.extension())
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
        } else {
            out.write_all(b"null")
                .map_err(|e| format!("stdout write error: {e}"))?;
        }
        if let Some(deltas) = &section_deltas {
            out.write_all(b",\"section_deltas\":{")
                .map_err(|e| format!("stdout write error: {e}"))?;
            for (idx, (name, bytes)) in deltas.iter().enumerate() {
                if idx > 0 {
                    out.write_all(b",")
                        .map_err(|e| format!("stdout write error: {e}"))?;
                }
                write!(out, "{}:{bytes}", json_quote(name))
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
            out.write_all(b"}")
                .map_err(|e| format!("stdout write error: {e}"))?;
        }
        if let Some(sdiff) = &string_diff {
            write!(
                out,
                ",\"string_diff\":{{\"truncated\":{},\"added\":[",
                sdiff.truncated
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
            for (idx, s) in sdiff.added.iter().enumerate() {
                if idx > 0 {
                    out.write_all(b",")
                        .map_err(|e| format!("stdout write error: {e}"))?;
                }
                out.write_all(json_quote(s).as_bytes())
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
            out.write_all(b"],\"removed\":[")
                .map_err(|e| format!("stdout write error: {e}"))?;
            for (idx, s) in sdiff.removed.iter().enumerate() {
                if idx > 0 {
                    out.write_all(b",")
                        .map_err(|e| format!("stdout write error: {e}"))?;
                }
                out.write_all(json_quote(s).as_bytes())
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
            out.write_all(b"]}")
                .map_err(|e| format!("stdout write error: {e}"))?;
            if !sdiff.section_diffs.is_empty() {
                out.write_all(b",\"section_string_diffs\":{")
                    .map_err(|e| format!("stdout write error: {e}"))?;
                for (sec_idx, (sec_name, sec_diff)) in sdiff.section_diffs.iter().enumerate() {
                    if sec_idx > 0 {
                        out.write_all(b",")
                            .map_err(|e| format!("stdout write error: {e}"))?;
                    }
                    write!(out, "{}:{{\"added\":[", json_quote(sec_name))
                        .map_err(|e| format!("stdout write error: {e}"))?;
                    for (idx, s) in sec_diff.added.iter().enumerate() {
                        if idx > 0 {
                            out.write_all(b",")
                                .map_err(|e| format!("stdout write error: {e}"))?;
                        }
                        out.write_all(json_quote(s).as_bytes())
                            .map_err(|e| format!("stdout write error: {e}"))?;
                    }
                    out.write_all(b"],\"removed\":[")
                        .map_err(|e| format!("stdout write error: {e}"))?;
                    for (idx, s) in sec_diff.removed.iter().enumerate() {
                        if idx > 0 {
                            out.write_all(b",")
                                .map_err(|e| format!("stdout write error: {e}"))?;
                        }
                        out.write_all(json_quote(s).as_bytes())
                            .map_err(|e| format!("stdout write error: {e}"))?;
                    }
                    out.write_all(b"]}")
                        .map_err(|e| format!("stdout write error: {e}"))?;
                }
                out.write_all(b"}")
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
        }
        if let Some(budget) = opts.max_delta_bytes {
            write!(out, ",\"max_delta_bytes\":{budget}")
                .map_err(|e| format!("stdout write error: {e}"))?;
        }
        out.write_all(b",\"hunks\":[")
            .map_err(|e| format!("stdout write error: {e}"))?;
        for (idx, h) in result.hunks.iter().enumerate() {
            if idx > 0 {
                out.write_all(b",")
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
            let kind_str = match h.kind {
                DiffKind::Modified => "modified",
                DiffKind::Inserted => "inserted",
                DiffKind::Deleted => "deleted",
            };
            write!(
                out,
                "{{\"kind\":{},\"left_offset\":{},\"left_len\":{},\"right_offset\":{},\"right_len\":{}}}",
                json_quote(kind_str),
                h.left_offset,
                h.left_len,
                h.right_offset,
                h.right_len
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
        }
        writeln!(out, "]}}").map_err(|e| format!("stdout write error: {e}"))?;
    } else if opts.markdown {
        write_diff_markdown(
            out,
            left,
            right,
            &result,
            exported_info.as_ref(),
            section_deltas.as_ref(),
            string_diff.as_ref(),
        )?;
    } else {
        writeln!(
            out,
            "Diff [{}]: {} ({} B) vs {} ({} B)",
            result.mode_used.label(),
            display_path(left),
            result.left_len,
            display_path(right),
            result.right_len
        )
        .map_err(|e| format!("stdout write error: {e}"))?;
        writeln!(
            out,
            "Status: {} ({} differing byte(s), {} hunk(s){})",
            if result.is_identical() {
                "identical"
            } else {
                "different"
            },
            result.differing_bytes,
            result.hunks.len(),
            if result.truncated { ", truncated" } else { "" }
        )
        .map_err(|e| format!("stdout write error: {e}"))?;
        if let Some((path, fmt, len)) = &exported_info {
            writeln!(
                out,
                "Exported {} patch to {} ({len} B)",
                fmt.display_name(),
                display_path(path)
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
        }
        if let Some(deltas) = &section_deltas {
            writeln!(out, "Section delta attribution:")
                .map_err(|e| format!("stdout write error: {e}"))?;
            if deltas.is_empty() {
                writeln!(out, "  (none)").map_err(|e| format!("stdout write error: {e}"))?;
            } else {
                for (name, bytes) in deltas {
                    writeln!(out, "  {}: {bytes} B", display_escape(name))
                        .map_err(|e| format!("stdout write error: {e}"))?;
                }
            }
        }
        if let Some(sdiff) = &string_diff {
            writeln!(
                out,
                "String diff (+{} added, -{} removed{}):",
                sdiff.added.len(),
                sdiff.removed.len(),
                if sdiff.truncated { ", truncated" } else { "" }
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
            for s in sdiff.added.iter().take(64) {
                writeln!(out, "  + {}", display_escape(s))
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
            if sdiff.added.len() > 64 {
                writeln!(
                    out,
                    "  ... and {} more added string(s)",
                    sdiff.added.len() - 64
                )
                .map_err(|e| format!("stdout write error: {e}"))?;
            }
            for s in sdiff.removed.iter().take(64) {
                writeln!(out, "  - {}", display_escape(s))
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
            if sdiff.removed.len() > 64 {
                writeln!(
                    out,
                    "  ... and {} more removed string(s)",
                    sdiff.removed.len() - 64
                )
                .map_err(|e| format!("stdout write error: {e}"))?;
            }
            if !sdiff.section_diffs.is_empty() {
                writeln!(out, "Section string diff:")
                    .map_err(|e| format!("stdout write error: {e}"))?;
                for (sec_name, sec_diff) in &sdiff.section_diffs {
                    writeln!(
                        out,
                        "  [{}] (+{}, -{}):",
                        display_escape(sec_name),
                        sec_diff.added.len(),
                        sec_diff.removed.len()
                    )
                    .map_err(|e| format!("stdout write error: {e}"))?;
                    for s in sec_diff.added.iter().take(16) {
                        writeln!(out, "    + {}", display_escape(s))
                            .map_err(|e| format!("stdout write error: {e}"))?;
                    }
                    for s in sec_diff.removed.iter().take(16) {
                        writeln!(out, "    - {}", display_escape(s))
                            .map_err(|e| format!("stdout write error: {e}"))?;
                    }
                }
            }
        }
        for (idx, h) in result.hunks.iter().take(64).enumerate() {
            let kind_str = match h.kind {
                DiffKind::Modified => "MOD",
                DiffKind::Inserted => "INS",
                DiffKind::Deleted => "DEL",
            };
            writeln!(
                out,
                "  #{idx} {kind_str} L[0x{:X}..+{}] <-> R[0x{:X}..+{}]",
                h.left_offset, h.left_len, h.right_offset, h.right_len
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
        }
        if result.hunks.len() > 64 {
            writeln!(out, "  ... and {} more hunk(s)", result.hunks.len() - 64)
                .map_err(|e| format!("stdout write error: {e}"))?;
        }
    }

    if let Some(budget) = opts.max_delta_bytes
        && result.differing_bytes > budget
    {
        return Err(format!(
            "diff gate failed: {} differing byte(s) exceeds --max-delta-bytes budget of {budget}",
            result.differing_bytes
        ));
    }

    Ok(())
}

struct SectionStringDiff {
    added: Vec<String>,
    removed: Vec<String>,
}

struct StringDiffSummary {
    added: Vec<String>,
    removed: Vec<String>,
    truncated: bool,
    section_diffs: BTreeMap<String, SectionStringDiff>,
}

#[derive(Debug, Clone)]
struct SectionSpanEntry {
    start: u64,
    end: u64,
    depth: usize,
    order: usize,
    label: String,
}

fn collect_attributed_sections(
    node: &StructureNode,
    prefix: &str,
    parent_span: Option<(u64, u64)>,
    out: &mut Vec<SectionSpanEntry>,
) {
    let label = if prefix.is_empty() {
        node.name.clone()
    } else {
        format!("{prefix}/{}", node.name)
    };
    let end = node.end_offset();
    let is_bitfield_overlay = node.children.is_empty()
        && parent_span == Some((node.offset, end))
        && node.name.contains('[')
        && node.name.ends_with(']');
    if node.length > 0 && !is_bitfield_overlay {
        let order = out.len();
        out.push(SectionSpanEntry {
            start: node.offset,
            end,
            depth: node.depth,
            order,
            label: label.clone(),
        });
    }
    let span = (node.length > 0).then_some((node.offset, end));
    for child in &node.children {
        collect_attributed_sections(child, &label, span, out);
    }
}

fn winning_section_at(
    offset: u64,
    inclusive_end: bool,
    sections: &[SectionSpanEntry],
) -> Option<&str> {
    sections
        .iter()
        .filter(|s| {
            offset >= s.start
                && if inclusive_end {
                    offset <= s.end
                } else {
                    offset < s.end
                }
        })
        .min_by_key(|s| (s.end - s.start, usize::MAX - s.depth, s.order))
        .map(|s| s.label.as_str())
}

fn extract_attributed_sections(
    doc: &Document,
    schema: Option<&Path>,
    user_schema_dir: Option<&Path>,
) -> Result<Vec<SectionSpanEntry>, String> {
    let parsed = parse_document_with_optional_schema(
        doc,
        schema,
        user_schema_dir,
        ParseLimits::default(),
        4,
        2048,
    )?;
    let mut sections: Vec<SectionSpanEntry> = Vec::new();
    for root in &parsed.roots {
        collect_attributed_sections(root, "", None, &mut sections);
    }
    Ok(sections)
}

fn compute_section_deltas(
    diff: &DiffResult,
    sections: &[SectionSpanEntry],
) -> BTreeMap<String, u64> {
    let mut out: BTreeMap<String, u64> = BTreeMap::new();
    for hunk in &diff.hunks {
        let h_len = hunk.left_len.max(hunk.right_len);
        if h_len == 0 {
            continue;
        }
        let h_start = hunk.left_offset;
        if hunk.left_len == 0 {
            let label = winning_section_at(h_start, true, sections).unwrap_or("<unattributed>");
            *out.entry(label.to_owned()).or_insert(0) += h_len;
            continue;
        }
        let h_end = h_start.saturating_add(hunk.left_len);
        let mut pts = Vec::new();
        pts.push(h_start);
        pts.push(h_end);
        for s in sections {
            if s.start > h_start && s.start < h_end {
                pts.push(s.start);
            }
            if s.end > h_start && s.end < h_end {
                pts.push(s.end);
            }
        }
        pts.sort_unstable();
        pts.dedup();
        for win in pts.windows(2) {
            let a = win[0];
            let b = win[1];
            if b > a {
                let label = winning_section_at(a, false, sections).unwrap_or("<unattributed>");
                *out.entry(label.to_owned()).or_insert(0) += b - a;
            }
        }
        if hunk.right_len > hunk.left_len {
            let growth = hunk.right_len - hunk.left_len;
            let label = winning_section_at(h_start, false, sections)
                .or_else(|| winning_section_at(h_start, true, sections))
                .unwrap_or("<unattributed>");
            *out.entry(label.to_owned()).or_insert(0) += growth;
        }
    }
    out
}

fn compute_string_diff(
    left_doc: &Document,
    right_doc: &Document,
    min_string_len: usize,
    left_sections: Option<&[SectionSpanEntry]>,
    right_sections: Option<&[SectionSpanEntry]>,
    cancel: &AtomicBool,
) -> Result<StringDiffSummary, String> {
    let opts = StringExtractOptions {
        min_len: min_string_len.max(1),
        max_results: 4096,
        max_string_chars: 128,
        ..StringExtractOptions::default()
    };
    let (left_strings, left_trunc) = extract_strings(left_doc, opts, cancel, |_| {})
        .map_err(|e| format!("left string extraction failed: {e}"))?;
    let (right_strings, right_trunc) = extract_strings(right_doc, opts, cancel, |_| {})
        .map_err(|e| format!("right string extraction failed: {e}"))?;

    let mut left_set: BTreeSet<String> = BTreeSet::new();
    let mut left_by_sec: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for s in left_strings {
        if let Some(secs) = left_sections {
            let label = winning_section_at(s.offset, false, secs)
                .unwrap_or("<unattributed>")
                .to_owned();
            left_by_sec.entry(label).or_default().insert(s.text.clone());
        }
        left_set.insert(s.text);
    }

    let mut right_set: BTreeSet<String> = BTreeSet::new();
    let mut right_by_sec: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for s in right_strings {
        if let Some(secs) = right_sections {
            let label = winning_section_at(s.offset, false, secs)
                .unwrap_or("<unattributed>")
                .to_owned();
            right_by_sec
                .entry(label)
                .or_default()
                .insert(s.text.clone());
        }
        right_set.insert(s.text);
    }

    let mut section_diffs: BTreeMap<String, SectionStringDiff> = BTreeMap::new();
    if left_sections.is_some() || right_sections.is_some() {
        let all_secs: BTreeSet<&String> = left_by_sec.keys().chain(right_by_sec.keys()).collect();
        for sec in all_secs {
            let empty = BTreeSet::new();
            let l_sec = left_by_sec.get(sec).unwrap_or(&empty);
            let r_sec = right_by_sec.get(sec).unwrap_or(&empty);
            let added: Vec<String> = r_sec.difference(l_sec).cloned().collect();
            let removed: Vec<String> = l_sec.difference(r_sec).cloned().collect();
            if !added.is_empty() || !removed.is_empty() {
                section_diffs.insert(sec.clone(), SectionStringDiff { added, removed });
            }
        }
    }

    let added = right_set.difference(&left_set).cloned().collect();
    let removed = left_set.difference(&right_set).cloned().collect();
    Ok(StringDiffSummary {
        added,
        removed,
        truncated: left_trunc || right_trunc,
        section_diffs,
    })
}

fn write_diff_markdown(
    out: &mut dyn Write,
    left: &Path,
    right: &Path,
    result: &DiffResult,
    exported_info: Option<&(PathBuf, PatchFormat, usize)>,
    section_deltas: Option<&BTreeMap<String, u64>>,
    string_diff: Option<&StringDiffSummary>,
) -> Result<(), String> {
    let w_err = |e| format!("stdout write error: {e}");
    writeln!(out, "# Binary Diff Report").map_err(w_err)?;
    writeln!(out).map_err(w_err)?;
    writeln!(out, "| Property | Value |").map_err(w_err)?;
    writeln!(out, "| --- | --- |").map_err(w_err)?;
    writeln!(out, "| Mode | `{}` |", result.mode_used.label()).map_err(w_err)?;
    writeln!(
        out,
        "| Left | {} ({} B) |",
        md_table_cell(&md_code(&display_path(left))),
        result.left_len
    )
    .map_err(w_err)?;
    writeln!(
        out,
        "| Right | {} ({} B) |",
        md_table_cell(&md_code(&display_path(right))),
        result.right_len
    )
    .map_err(w_err)?;
    writeln!(
        out,
        "| Status | {} |",
        if result.is_identical() {
            "identical"
        } else {
            "different"
        }
    )
    .map_err(w_err)?;
    writeln!(out, "| Differing Bytes | {} |", result.differing_bytes).map_err(w_err)?;
    writeln!(
        out,
        "| Hunks | {}{} |",
        result.hunks.len(),
        if result.truncated { " (truncated)" } else { "" }
    )
    .map_err(w_err)?;
    if let Some((path, fmt, len)) = exported_info {
        writeln!(
            out,
            "| Exported Patch | {} ({}, {} B) |",
            md_table_cell(&md_code(&display_path(path))),
            fmt.display_name(),
            len
        )
        .map_err(w_err)?;
    }

    if let Some(deltas) = section_deltas {
        writeln!(out).map_err(w_err)?;
        writeln!(out, "## Section Delta Attribution").map_err(w_err)?;
        writeln!(out).map_err(w_err)?;
        if deltas.is_empty() {
            writeln!(out, "_None_").map_err(w_err)?;
        } else {
            writeln!(out, "| Section | Changed Bytes |").map_err(w_err)?;
            writeln!(out, "| --- | ---: |").map_err(w_err)?;
            for (name, bytes) in deltas {
                let cell = md_table_cell(&md_code(&display_escape(name)));
                writeln!(out, "| {cell} | {bytes} |").map_err(w_err)?;
            }
        }
    }

    if let Some(sdiff) = string_diff {
        writeln!(out).map_err(w_err)?;
        writeln!(
            out,
            "## String Diff (+{}, -{}{})",
            sdiff.added.len(),
            sdiff.removed.len(),
            if sdiff.truncated { ", truncated" } else { "" }
        )
        .map_err(w_err)?;
        for s in sdiff.added.iter().take(64) {
            writeln!(out, "- `+` {}", md_code(&display_escape(s))).map_err(w_err)?;
        }
        for s in sdiff.removed.iter().take(64) {
            writeln!(out, "- `-` {}", md_code(&display_escape(s))).map_err(w_err)?;
        }
        if !sdiff.section_diffs.is_empty() {
            writeln!(out).map_err(w_err)?;
            writeln!(out, "### Section String Diffs").map_err(w_err)?;
            for (sec_name, sec_diff) in &sdiff.section_diffs {
                writeln!(
                    out,
                    "- {} (+{}, -{})",
                    md_code(&display_escape(sec_name)),
                    sec_diff.added.len(),
                    sec_diff.removed.len()
                )
                .map_err(w_err)?;
                for s in sec_diff.added.iter().take(16) {
                    writeln!(out, "  - `+` {}", md_code(&display_escape(s))).map_err(w_err)?;
                }
                for s in sec_diff.removed.iter().take(16) {
                    writeln!(out, "  - `-` {}", md_code(&display_escape(s))).map_err(w_err)?;
                }
            }
        }
    }

    writeln!(out).map_err(w_err)?;
    writeln!(out, "## Hunks").map_err(w_err)?;
    writeln!(out).map_err(w_err)?;
    if result.hunks.is_empty() {
        writeln!(out, "_No differing hunks._").map_err(w_err)?;
    } else {
        writeln!(out, "| # | Kind | Left Range | Right Range |").map_err(w_err)?;
        writeln!(out, "| ---: | --- | --- | --- |").map_err(w_err)?;
        for (idx, h) in result.hunks.iter().take(64).enumerate() {
            let kind_str = match h.kind {
                DiffKind::Modified => "MOD",
                DiffKind::Inserted => "INS",
                DiffKind::Deleted => "DEL",
            };
            writeln!(
                out,
                "| {idx} | `{kind_str}` | `0x{:X}..+{}` | `0x{:X}..+{}` |",
                h.left_offset, h.left_len, h.right_offset, h.right_len
            )
            .map_err(w_err)?;
        }
        if result.hunks.len() > 64 {
            writeln!(out, "\n_... and {} more hunk(s)_", result.hunks.len() - 64).map_err(w_err)?;
        }
    }
    Ok(())
}

pub fn run_patch(
    base: &Path,
    patch: &Path,
    output: &Path,
    format: Option<&str>,
) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    patch_to_writer(base, patch, output, format, &mut out)
}

pub fn patch_to_writer(
    base: &Path,
    patch: &Path,
    output: &Path,
    format: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let base_doc = open_cli_source(base)?;
    let meta = std::fs::metadata(patch)
        .map_err(|e| format!("failed to stat patch {}: {e}", patch.display()))?;
    if meta.len() > MAX_PATCH_OUTPUT_BYTES {
        return Err(format!(
            "patch file exceeds limit ({} B > {} B)",
            meta.len(),
            MAX_PATCH_OUTPUT_BYTES
        ));
    }
    let patch_bytes = nybble_core::patch::read_patch_file(patch)
        .map_err(|e| format!("failed to read patch {}: {e}", patch.display()))?;

    let patch_fmt = if let Some(fmt_raw) = format {
        parse_patch_format_name(fmt_raw)?
    } else {
        PatchFormat::detect(&patch_bytes)
            .or_else(|| PatchFormat::from_path(patch))
            .ok_or_else(|| {
                format!(
                    "unrecognized patch format for {}; pass --format bps|ips|hex",
                    patch.display()
                )
            })?
    };

    let base_len = base_doc.len();
    let patched = apply_patch(&base_doc, &patch_bytes, patch_fmt)
        .map_err(|e| format!("patch apply failed: {e}"))?;
    let out_len = patched.len();
    drop(base_doc);
    write_atomic_bytes(output, &patched)?;

    writeln!(
        out,
        "Applied {} patch {} -> {} ({} -> {} bytes)",
        patch_fmt.display_name(),
        display_path(patch),
        display_path(output),
        base_len,
        out_len
    )
    .map_err(|e| format!("stdout write error: {e}"))?;
    Ok(())
}

pub fn run_validate_schema(path: &Path) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    validate_schema_to_writer(path, &mut out)
}

pub fn validate_schema_to_writer(path: &Path, out: &mut dyn Write) -> Result<(), String> {
    if !path.exists() {
        return Err(format!("schema path does not exist: {}", path.display()));
    }
    if path.is_file() {
        let mut reg = SchemaRegistry::new();
        let spec = reg
            .load_file(path)
            .map_err(|e| format!("ERR {}: {e}", path.display()))?;
        let magic_count = usize::from(spec.magic.is_some()) + spec.magics.len();
        writeln!(
            out,
            "OK {}: {} (id={}, {} magic(s), {} root field(s))",
            display_path(path),
            display_escape(&spec.name),
            display_escape(&spec.id),
            magic_count,
            spec.fields.len()
        )
        .map_err(|e| format!("stdout write error: {e}"))?;
        return Ok(());
    }

    let mut files = Vec::new();
    for entry in std::fs::read_dir(path)
        .map_err(|e| format!("failed to read directory {}: {e}", path.display()))?
    {
        let entry = entry.map_err(|e| format!("directory entry error: {e}"))?;
        let p = entry.path();
        if p.is_file()
            && p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
        {
            files.push(p);
        }
    }
    files.sort();
    if files.is_empty() {
        return Err(format!("no .toml schemas found in {}", path.display()));
    }

    let mut reg = SchemaRegistry::new();
    let mut seen_ids: HashMap<String, PathBuf> = HashMap::new();
    let mut failures = Vec::new();
    let mut passed = 0usize;
    for f in &files {
        match reg.load_file(f) {
            Ok(spec) => {
                if let Some(prev) = seen_ids.get(&spec.id) {
                    let msg = format!(
                        "ERR {}: duplicate schema id '{}' (already declared in {})",
                        display_path(f),
                        display_escape(&spec.id),
                        display_path(prev)
                    );
                    writeln!(out, "{msg}").map_err(|e| format!("stdout write error: {e}"))?;
                    failures.push(msg);
                    continue;
                }
                seen_ids.insert(spec.id.clone(), f.clone());
                passed += 1;
                let magic_count = usize::from(spec.magic.is_some()) + spec.magics.len();
                writeln!(
                    out,
                    "OK {}: {} (id={}, {} magic(s), {} root field(s))",
                    display_path(f),
                    display_escape(&spec.name),
                    display_escape(&spec.id),
                    magic_count,
                    spec.fields.len()
                )
                .map_err(|e| format!("stdout write error: {e}"))?;
            }
            Err(err) => {
                let msg = format!(
                    "ERR {}: {}",
                    display_path(f),
                    display_escape_multiline(&err.to_string())
                );
                writeln!(out, "{msg}").map_err(|e| format!("stdout write error: {e}"))?;
                failures.push(msg);
            }
        }
    }

    if failures.is_empty() {
        writeln!(out, "Validated {passed} schema(s) successfully")
            .map_err(|e| format!("stdout write error: {e}"))?;
        Ok(())
    } else {
        Err(format!(
            "{} of {} schema(s) failed validation",
            failures.len(),
            files.len()
        ))
    }
}

pub fn run_slice(
    file: &Path,
    offset_raw: &str,
    length_raw: &str,
    output: &Path,
) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    slice_to_writer(file, offset_raw, length_raw, output, &mut out)
}

pub fn slice_to_writer(
    file: &Path,
    offset_raw: &str,
    length_raw: &str,
    output: &Path,
    out: &mut dyn Write,
) -> Result<(), String> {
    let offset = parse_u64_arg(offset_raw)?;
    let length = parse_u64_arg(length_raw)?;
    if length == 0 {
        return Err("slice length must be > 0".to_owned());
    }
    let doc = open_cli_source(file)?;
    let end_inclusive = offset
        .checked_add(length - 1)
        .ok_or_else(|| "slice range overflows u64".to_owned())?;
    if end_inclusive >= doc.len() {
        return Err(format!(
            "slice range 0x{offset:X}..=0x{end_inclusive:X} exceeds file size {} B",
            doc.len()
        ));
    }
    let cancel = AtomicBool::new(false);
    let written = doc
        .snapshot()
        .write_range_atomic_to_path(offset, end_inclusive, output, &cancel, |_| {})
        .map_err(|e| format!("slice failed: {e}"))?;
    writeln!(
        out,
        "Wrote {written} bytes (0x{offset:X}..=0x{end_inclusive:X}) to {}",
        display_path(output)
    )
    .map_err(|e| format!("stdout write error: {e}"))?;
    Ok(())
}

pub fn run_split(
    file: &Path,
    chunk_size_raw: &str,
    out_dir: &Path,
    prefix: Option<&str>,
) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    split_to_writer(file, chunk_size_raw, out_dir, prefix, &mut out)
}

pub fn split_to_writer(
    file: &Path,
    chunk_size_raw: &str,
    out_dir: &Path,
    prefix: Option<&str>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let chunk_size = parse_u64_arg(chunk_size_raw)?;
    let doc = open_cli_source(file)?;
    let prefix_str = prefix
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if file.as_os_str() == "-" {
                Some("stdin")
            } else {
                file.file_name().and_then(|s| s.to_str())
            }
        })
        .unwrap_or("chunk");
    let cancel = AtomicBool::new(false);
    let parts = split_file_chunks(&doc, out_dir, prefix_str, chunk_size, 4096, &cancel, |_| {})
        .map_err(|e| format!("split failed: {e}"))?;
    writeln!(
        out,
        "Split {} ({} B) into {} chunk(s) in {}",
        display_path(file),
        doc.len(),
        parts.len(),
        display_path(out_dir)
    )
    .map_err(|e| format!("stdout write error: {e}"))?;
    for part in &parts {
        writeln!(out, "  {}", display_path(part))
            .map_err(|e| format!("stdout write error: {e}"))?;
    }
    Ok(())
}

pub fn run_concat(inputs: &[PathBuf], output: &Path) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    concat_to_writer(inputs, output, &mut out)
}

pub fn concat_to_writer(
    inputs: &[PathBuf],
    output: &Path,
    out: &mut dyn Write,
) -> Result<(), String> {
    let cancel = AtomicBool::new(false);
    let total = concatenate_files(inputs, output, &cancel, |_| {})
        .map_err(|e| format!("concat failed: {e}"))?;
    writeln!(
        out,
        "Concatenated {} file(s) ({total} B) into {}",
        inputs.len(),
        display_path(output)
    )
    .map_err(|e| format!("stdout write error: {e}"))?;
    Ok(())
}

#[derive(Debug, Clone, Default)]
pub struct HashCrcOptions<'a> {
    pub preset: Option<&'a str>,
    pub width: Option<u8>,
    pub poly: Option<&'a str>,
    pub init: Option<&'a str>,
    pub xorout: Option<&'a str>,
    pub refin: bool,
    pub refout: bool,
}

fn resolve_custom_crc_params(
    crc: &HashCrcOptions<'_>,
) -> Result<Option<(String, CrcParams)>, String> {
    let has_custom = crc.width.is_some()
        || crc.poly.is_some()
        || crc.init.is_some()
        || crc.xorout.is_some()
        || crc.refin
        || crc.refout;
    if crc.preset.is_some() && has_custom {
        return Err("cannot combine --crc-preset with custom --crc-* flags".to_owned());
    }
    if let Some(name) = crc.preset {
        let key = name.trim().to_ascii_lowercase();
        let entry = match key.as_str() {
            "crc32" | "crc32-ieee" | "crc-32" => ("CRC32-IEEE", CrcParams::CRC32_IEEE),
            "crc32c" | "crc-32c" => ("CRC32C", CrcParams::CRC32C),
            "crc16" | "crc16-ccitt" | "crc16-ccitt-false" => {
                ("CRC16-CCITT-FALSE", CrcParams::CRC16_CCITT_FALSE)
            }
            "crc16-ibm" | "crc16-arc" => ("CRC16-IBM", CrcParams::CRC16_IBM),
            "crc16-modbus" | "modbus" => (
                "CRC16-MODBUS",
                CrcParams {
                    width: 16,
                    poly: 0x8005,
                    init: 0xFFFF,
                    refin: true,
                    refout: true,
                    xorout: 0x0000,
                },
            ),
            "crc64-ecma" => ("CRC64-ECMA", CrcParams::CRC64_ECMA),
            "crc64" | "crc64-xz" => ("CRC64-XZ", CrcParams::CRC64_XZ),
            other => {
                return Err(format!(
                    "unknown --crc-preset '{other}'; expected crc32, crc32c, crc16-ccitt, crc16-modbus, crc16-ibm, crc64-ecma, or crc64-xz"
                ));
            }
        };
        return Ok(Some((entry.0.to_owned(), entry.1)));
    }
    if !has_custom {
        return Ok(None);
    }
    let width = crc
        .width
        .ok_or_else(|| "custom CRC requires --crc-width <1..=64>".to_owned())?;
    if !(1..=64).contains(&width) {
        return Err(format!("--crc-width {width} must be in 1..=64"));
    }
    let poly_raw = crc
        .poly
        .ok_or_else(|| "custom CRC requires --crc-poly <HEX|DEC>".to_owned())?;
    let poly = parse_u64_arg(poly_raw)?;
    let init = match crc.init {
        Some(raw) => parse_u64_arg(raw)?,
        None => 0,
    };
    let xorout = match crc.xorout {
        Some(raw) => parse_u64_arg(raw)?,
        None => 0,
    };
    Ok(Some((
        format!("custom-{width}"),
        CrcParams {
            width,
            poly,
            init,
            refin: crc.refin,
            refout: crc.refout,
            xorout,
        },
    )))
}

pub fn run_hash(
    file: &Path,
    offset: Option<&str>,
    length: Option<&str>,
    json: bool,
    crc: &HashCrcOptions<'_>,
) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    hash_to_writer(file, offset, length, json, crc, &mut out)
}

pub fn hash_to_writer(
    file: &Path,
    offset: Option<&str>,
    length: Option<&str>,
    json: bool,
    crc: &HashCrcOptions<'_>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let src = open_cli_source(file)?;
    hash_source_to_writer_with_options(
        &file.to_string_lossy(),
        &src,
        offset,
        length,
        json,
        crc,
        out,
    )
}

#[cfg_attr(not(test), allow(dead_code))]
pub fn hash_source_to_writer(
    label: &str,
    src: &dyn ByteSource,
    offset: Option<&str>,
    length: Option<&str>,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    hash_source_to_writer_with_options(
        label,
        src,
        offset,
        length,
        json,
        &HashCrcOptions::default(),
        out,
    )
}

pub fn hash_source_to_writer_with_options(
    label: &str,
    src: &dyn ByteSource,
    offset: Option<&str>,
    length: Option<&str>,
    json: bool,
    crc: &HashCrcOptions<'_>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let custom_crc_spec = resolve_custom_crc_params(crc)?;
    let start = match offset {
        Some(raw) => parse_u64_arg(raw)?,
        None => 0,
    };
    if start > src.len() {
        return Err(format!(
            "hash offset 0x{start:X} exceeds input length {} B",
            src.len()
        ));
    }
    let len = match length {
        Some(raw) => parse_u64_arg(raw)?,
        None => src.len().saturating_sub(start),
    };
    if start.saturating_add(len) > src.len() {
        return Err(format!(
            "hash range 0x{start:X}..+{} exceeds input length {} B",
            len,
            src.len()
        ));
    }
    let cancel = AtomicBool::new(false);
    let stats = compute_selection_stats(src, start, len, &cancel)
        .map_err(|e| format!("hash computation failed: {e}"))?;
    let custom_crc_result = match custom_crc_spec {
        Some((name, params)) => {
            let val = compute_custom_crc(src, start, len, params, &cancel)
                .map_err(|e| format!("custom CRC calculation failed: {e}"))?;
            let hex_width = usize::from(params.width).div_ceil(4);
            let val_hex = format!("0x{val:0hex_width$X}");
            let poly_hex = format!("0x{:X}", params.poly & params.mask());
            Some((name, params.width, poly_hex, val_hex))
        }
        None => None,
    };

    if json {
        write!(
            out,
            "{{\"source\":{},\"offset\":{},\"length\":{},\"crc32\":\"{:08X}\",\"crc32c\":\"{:08X}\",\"crc16_ccitt\":\"{:04X}\",\"crc64_xz\":\"{:016X}\",\"adler32\":\"{:08X}\",\"md5\":{},\"sha1\":{},\"sha256\":{},\"sha512\":{},\"blake3\":{},\"entropy\":{:.6},\"mean\":{:.4},\"zero_count\":{},\"printable_ascii_count\":{}",
            json_quote(label),
            start,
            stats.len,
            stats.crc32,
            stats.crc32c,
            stats.crc16_ccitt,
            stats.crc64_xz,
            stats.adler32,
            json_quote(&stats.md5_hex()),
            json_quote(&stats.sha1_hex()),
            json_quote(&stats.sha256_hex()),
            json_quote(&stats.sha512_hex()),
            json_quote(&stats.blake3_hex()),
            stats.entropy,
            stats.mean,
            stats.zero_count,
            stats.printable_ascii_count,
        )
        .map_err(|e| format!("stdout write error: {e}"))?;
        if let Some((ref name, width, ref poly_hex, ref val_hex)) = custom_crc_result {
            write!(
                out,
                ",\"custom_crc\":{{\"name\":{},\"width\":{width},\"poly\":{},\"value\":{}}}",
                json_quote(name),
                json_quote(poly_hex),
                json_quote(val_hex),
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
        }
        match (stats.min_byte, stats.max_byte) {
            (Some(mn), Some(mx)) => {
                writeln!(out, ",\"min_byte\":{mn},\"max_byte\":{mx}}}")
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
            _ => {
                writeln!(out, ",\"min_byte\":null,\"max_byte\":null}}")
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
        }
    } else {
        writeln!(
            out,
            "Source: {} (0x{start:X}..+{} B)",
            display_escape(label),
            stats.len
        )
        .map_err(|e| format!("stdout write error: {e}"))?;
        writeln!(out, "CRC32:      0x{:08X}", stats.crc32)
            .map_err(|e| format!("stdout write error: {e}"))?;
        writeln!(out, "CRC32C:     0x{:08X}", stats.crc32c)
            .map_err(|e| format!("stdout write error: {e}"))?;
        writeln!(out, "CRC16:      0x{:04X}", stats.crc16_ccitt)
            .map_err(|e| format!("stdout write error: {e}"))?;
        writeln!(out, "CRC64-XZ:   0x{:016X}", stats.crc64_xz)
            .map_err(|e| format!("stdout write error: {e}"))?;
        writeln!(out, "Adler-32:   0x{:08X}", stats.adler32)
            .map_err(|e| format!("stdout write error: {e}"))?;
        if let Some((ref name, width, _, ref val_hex)) = custom_crc_result {
            writeln!(out, "Custom CRC ({name}, {width}-bit): {val_hex}")
                .map_err(|e| format!("stdout write error: {e}"))?;
        }
        writeln!(out, "MD5:        {}", stats.md5_hex())
            .map_err(|e| format!("stdout write error: {e}"))?;
        writeln!(out, "SHA-1:      {}", stats.sha1_hex())
            .map_err(|e| format!("stdout write error: {e}"))?;
        writeln!(out, "SHA-256:    {}", stats.sha256_hex())
            .map_err(|e| format!("stdout write error: {e}"))?;
        writeln!(out, "SHA-512:    {}", stats.sha512_hex())
            .map_err(|e| format!("stdout write error: {e}"))?;
        writeln!(out, "BLAKE3:     {}", stats.blake3_hex())
            .map_err(|e| format!("stdout write error: {e}"))?;
        writeln!(
            out,
            "Entropy:    {:.4} bits/B | Mean: {:.2} | Zeros: {} | ASCII: {}",
            stats.entropy, stats.mean, stats.zero_count, stats.printable_ascii_count
        )
        .map_err(|e| format!("stdout write error: {e}"))?;
    }
    Ok(())
}

#[derive(Debug, Clone)]
pub struct SearchCliParams<'a> {
    pub hex: Option<&'a str>,
    pub utf8: Option<&'a str>,
    pub utf16: Option<&'a str>,
    pub regex: Option<&'a str>,
    pub typed: Option<&'a str>,
    pub value: Option<&'a str>,
    pub endian: &'a str,
    pub ignore_case: bool,
    pub max: usize,
    pub json: bool,
}

fn parse_typed_kind_arg(raw: &str) -> Result<TypedSearchKind, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "u16" => Ok(TypedSearchKind::U16),
        "i16" => Ok(TypedSearchKind::I16),
        "u32" => Ok(TypedSearchKind::U32),
        "i32" => Ok(TypedSearchKind::I32),
        "u64" => Ok(TypedSearchKind::U64),
        "i64" => Ok(TypedSearchKind::I64),
        "f16" => Ok(TypedSearchKind::F16),
        "f32" => Ok(TypedSearchKind::F32),
        "f64" => Ok(TypedSearchKind::F64),
        other => Err(format!(
            "unknown search type '{other}'; expected u16, i16, u32, i32, u64, i64, f16, f32, or f64"
        )),
    }
}

pub fn run_search(file: &Path, params: SearchCliParams<'_>) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    search_to_writer(file, params, &mut out)
}

pub fn search_to_writer(
    file: &Path,
    params: SearchCliParams<'_>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let src = open_cli_source(file)?;
    search_source_to_writer(&file.to_string_lossy(), &src, params, out)
}

pub fn search_source_to_writer(
    label: &str,
    src: &dyn ByteSource,
    params: SearchCliParams<'_>,
    out: &mut dyn Write,
) -> Result<(), String> {
    let mode_count = usize::from(params.hex.is_some())
        + usize::from(params.utf8.is_some())
        + usize::from(params.utf16.is_some())
        + usize::from(params.regex.is_some())
        + usize::from(params.typed.is_some() || params.value.is_some());
    if mode_count != 1 {
        return Err(
            "specify exactly one search mode: --hex, --utf8, --utf16, --regex, or --type with --value"
                .to_owned(),
        );
    }
    let endian = match params.endian.trim().to_ascii_lowercase().as_str() {
        "le" | "little" => Endianness::Little,
        "be" | "big" => Endianness::Big,
        other => return Err(format!("unknown endianness '{other}'; expected le or be")),
    };

    let is_regex = params.regex.is_some();
    let query = if let Some(h) = params.hex {
        let masked = parse_hex_wildcard_pattern(h).map_err(|e| e.to_string())?;
        if masked.iter().all(|m| m.mask == 0xFF) {
            SearchQuery::Bytes(masked.into_iter().map(|m| m.value).collect())
        } else {
            SearchQuery::MaskedBytes(masked)
        }
    } else if let Some(s) = params.utf8 {
        if s.is_empty() {
            return Err("--utf8 query must not be empty".to_owned());
        }
        SearchQuery::Utf8 {
            text: s.to_owned(),
            case_sensitive: !params.ignore_case,
        }
    } else if let Some(s) = params.utf16 {
        if s.is_empty() {
            return Err("--utf16 query must not be empty".to_owned());
        }
        SearchQuery::Utf16 {
            text: s.to_owned(),
            endian,
            case_sensitive: !params.ignore_case,
        }
    } else if let Some(pat) = params.regex {
        let _ = CompiledRegex::compile(pat, !params.ignore_case).map_err(|e| e.to_string())?;
        SearchQuery::Regex {
            pattern: pat.to_owned(),
            case_sensitive: !params.ignore_case,
        }
    } else {
        let kind_raw = params
            .typed
            .ok_or_else(|| "--value requires --type <KIND>".to_owned())?;
        let val_raw = params
            .value
            .ok_or_else(|| "--type requires --value <VALUE>".to_owned())?;
        let kind = parse_typed_kind_arg(kind_raw)?;
        let bytes = parse_typed_search_bytes(kind, val_raw, endian).map_err(|e| e.to_string())?;
        SearchQuery::Bytes(bytes)
    };

    if params.max == 0 {
        return Err("--max must be >= 1".to_owned());
    }
    let match_len = query.match_byte_len();
    let max_hits = params.max;
    let cancel = AtomicBool::new(false);
    let mut hits = search_all_matches(src, &query, 0, max_hits.saturating_add(1), &cancel, |_| {})
        .map_err(|e| format!("search failed: {e}"))?;
    let truncated = hits.len() > max_hits;
    if truncated {
        hits.truncate(max_hits);
    }

    if params.json {
        if is_regex {
            write!(
                out,
                "{{\"source\":{},\"match_bytes\":null,\"count\":{},\"truncated\":{},\"offsets\":[",
                json_quote(label),
                hits.len(),
                truncated,
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
        } else {
            write!(
                out,
                "{{\"source\":{},\"match_bytes\":{},\"count\":{},\"truncated\":{},\"offsets\":[",
                json_quote(label),
                match_len,
                hits.len(),
                truncated,
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
        }
        for (i, hit) in hits.iter().enumerate() {
            if i > 0 {
                out.write_all(b",")
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
            write!(out, "{}", hit.offset).map_err(|e| format!("stdout write error: {e}"))?;
        }
        if is_regex {
            out.write_all(b"],\"matches\":[")
                .map_err(|e| format!("stdout write error: {e}"))?;
            for (i, hit) in hits.iter().enumerate() {
                if i > 0 {
                    out.write_all(b",")
                        .map_err(|e| format!("stdout write error: {e}"))?;
                }
                write!(out, "{{\"offset\":{},\"len\":{}}}", hit.offset, hit.len)
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
        }
        writeln!(out, "]}}").map_err(|e| format!("stdout write error: {e}"))?;
    } else {
        let suffix = if truncated { " (truncated)" } else { "" };
        if is_regex {
            writeln!(
                out,
                "Search {}: {} match(es) (regex){suffix}",
                display_escape(label),
                hits.len()
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
            for hit in &hits {
                writeln!(
                    out,
                    "  0x{:08X} ({}, {} B)",
                    hit.offset, hit.offset, hit.len
                )
                .map_err(|e| format!("stdout write error: {e}"))?;
            }
        } else {
            writeln!(
                out,
                "Search {}: {} match(es) ({match_len} B){suffix}",
                display_escape(label),
                hits.len()
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
            for hit in &hits {
                writeln!(out, "  0x{:08X} ({})", hit.offset, hit.offset)
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub fn run_dump(
    file: &Path,
    offset: Option<&str>,
    length: Option<&str>,
    width: usize,
    group: usize,
    base_address: Option<&str>,
    markdown: bool,
    lowercase: bool,
) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    dump_to_writer(
        file,
        offset,
        length,
        width,
        group,
        base_address,
        markdown,
        lowercase,
        &mut out,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn dump_to_writer(
    file: &Path,
    offset: Option<&str>,
    length: Option<&str>,
    width: usize,
    group: usize,
    base_address: Option<&str>,
    markdown: bool,
    lowercase: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    let src = open_cli_source(file)?;
    dump_source_to_writer(
        &src,
        offset,
        length,
        width,
        group,
        base_address,
        markdown,
        lowercase,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn dump_source_to_writer(
    src: &dyn ByteSource,
    offset: Option<&str>,
    length: Option<&str>,
    width: usize,
    group: usize,
    base_address: Option<&str>,
    markdown: bool,
    lowercase: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    if !(1..=64).contains(&width) {
        return Err("--width must be between 1 and 64".to_owned());
    }
    if !matches!(group, 1 | 2 | 4 | 8) {
        return Err("--group must be 1, 2, 4, or 8".to_owned());
    }
    if group > width {
        return Err(format!(
            "--group ({group}) must not exceed --width ({width})"
        ));
    }
    let start = match offset {
        Some(raw) => parse_u64_arg(raw)?,
        None => 0,
    };
    if start > src.len() {
        return Err(format!(
            "dump offset 0x{start:X} exceeds input length {} B",
            src.len()
        ));
    }
    let len = match length {
        Some(raw) => parse_u64_arg(raw)?,
        None => src.len().saturating_sub(start),
    };
    if start.saturating_add(len) > src.len() {
        return Err(format!(
            "dump range 0x{start:X}..+{} exceeds input length {} B",
            len,
            src.len()
        ));
    }
    let base = match base_address {
        Some(raw) => parse_u64_arg(raw)?,
        None => start,
    };
    if base.checked_add(len.saturating_sub(1)).is_none() {
        return Err("base_address + length overflows 64-bit address space".to_owned());
    }
    write_hex_dump(
        src,
        start,
        len,
        HexDumpOptions {
            bytes_per_row: width,
            group_size: group,
            base_address: base,
            lowercase_hex: lowercase,
            markdown,
        },
        &mut *out,
    )
    .map_err(|e| format!("hex dump failed: {e}"))
}

pub fn run_import_ksy(input: &Path, output: Option<&Path>) -> Result<(), String> {
    if let Some(out_path) = output {
        let report = import_ksy_file(input)
            .map_err(|e| format!("failed to convert {}: {e}", input.display()))?;
        for warning in &report.warnings {
            eprintln!("warning: {}", display_escape(warning));
        }
        write_atomic_bytes(out_path, report.toml.as_bytes())?;
        eprintln!(
            "Converted '{}' ({} top-level fields) -> {}",
            display_escape(&report.name),
            report.field_count,
            display_path(out_path)
        );
    } else {
        let mut out = std::io::stdout().lock();
        let warnings = import_ksy_to_writer(input, &mut out)?;
        for warning in warnings {
            eprintln!("warning: {}", display_escape(&warning));
        }
    }
    Ok(())
}

pub fn import_ksy_to_writer(input: &Path, out: &mut dyn Write) -> Result<Vec<String>, String> {
    let report = import_ksy_file(input)
        .map_err(|e| format!("failed to convert {}: {e}", input.display()))?;
    out.write_all(report.toml.as_bytes())
        .map_err(|e| format!("stdout write error: {e}"))?;
    Ok(report.warnings)
}

pub fn run_strings(
    file: &Path,
    min_len: usize,
    ascii: bool,
    utf16le: bool,
    utf16be: bool,
    max: usize,
    json: bool,
) -> Result<(), String> {
    let mut out = std::io::stdout().lock();
    strings_to_writer(file, min_len, ascii, utf16le, utf16be, max, json, &mut out)
}

#[allow(clippy::too_many_arguments)]
pub fn strings_to_writer(
    file: &Path,
    min_len: usize,
    ascii: bool,
    utf16le: bool,
    utf16be: bool,
    max: usize,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    let src = open_cli_source(file)?;
    strings_source_to_writer(
        &file.to_string_lossy(),
        &src,
        min_len,
        ascii,
        utf16le,
        utf16be,
        max,
        json,
        out,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn strings_source_to_writer(
    label: &str,
    src: &dyn ByteSource,
    min_len: usize,
    ascii: bool,
    utf16le: bool,
    utf16be: bool,
    max: usize,
    json: bool,
    out: &mut dyn Write,
) -> Result<(), String> {
    if min_len == 0 {
        return Err("--min-len must be >= 1".to_owned());
    }
    if max == 0 {
        return Err("--max must be >= 1".to_owned());
    }
    let (use_ascii, use_le, use_be) = if !ascii && !utf16le && !utf16be {
        (true, true, false)
    } else {
        (ascii, utf16le, utf16be)
    };
    let cancel = AtomicBool::new(false);
    let opts = StringExtractOptions {
        min_len,
        max_results: max,
        max_string_chars: 256,
        ascii: use_ascii,
        utf16_le: use_le,
        utf16_be: use_be,
    };
    let (found, truncated) = extract_strings(src, opts, &cancel, |_| {})
        .map_err(|e| format!("string extraction failed: {e}"))?;

    if json {
        write!(
            out,
            "{{\"source\":{},\"count\":{},\"truncated\":{},\"strings\":[",
            json_quote(label),
            found.len(),
            truncated,
        )
        .map_err(|e| format!("stdout write error: {e}"))?;
        for (i, item) in found.iter().enumerate() {
            if i > 0 {
                out.write_all(b",")
                    .map_err(|e| format!("stdout write error: {e}"))?;
            }
            write!(
                out,
                "{{\"offset\":{},\"byte_len\":{},\"encoding\":{},\"text\":{}}}",
                item.offset,
                item.byte_len,
                json_quote(item.encoding.label()),
                json_quote(&item.text),
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
        }
        writeln!(out, "]}}").map_err(|e| format!("stdout write error: {e}"))?;
    } else {
        writeln!(
            out,
            "Strings in {}: {} found{}",
            display_escape(label),
            found.len(),
            if truncated { " (truncated)" } else { "" }
        )
        .map_err(|e| format!("stdout write error: {e}"))?;
        for item in &found {
            writeln!(
                out,
                "  0x{:08X} [{} {:>3} B] {}",
                item.offset,
                item.encoding.label(),
                item.byte_len,
                display_escape(&item.text)
            )
            .map_err(|e| format!("stdout write error: {e}"))?;
        }
    }
    Ok(())
}

fn parse_patch_format_name(raw: &str) -> Result<PatchFormat, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "ips" => Ok(PatchFormat::Ips),
        "bps" => Ok(PatchFormat::Bps),
        "hex" | "hexpatch" | "unified-hex" | "unified_hex" | "patch" => Ok(PatchFormat::UnifiedHex),
        other => Err(format!(
            "unknown patch format '{other}'; expected bps (recommended verified binary), ips (legacy <=16 MiB overwrite), or hex (readable text diff)"
        )),
    }
}

/// Writes `bytes` to `dest` atomically, creating its parent directory if needed, once the
/// symbolic links on the way to it have been checked (see
/// [`nybble_core::document::write_file_atomic`]).
fn write_atomic_bytes(dest: &Path, bytes: &[u8]) -> Result<(), String> {
    nybble_core::document::write_file_atomic(
        dest,
        bytes,
        nybble_core::document::NewFileMode::Shared,
    )
    .map_err(|err| format!("failed to write {}: {err}", dest.display()))
}

/// Makes file-derived text (node names and summaries, schema names, paths) safe for text-mode
/// CLI output: the [`is_unsafe_text_char`] characters (controls, and the invisible and
/// bidirectional formatting characters) become visible `\u{..}` escapes, so crafted input cannot
/// send terminal escape sequences, forge extra output lines, or hide or reorder what is displayed.
/// JSON output keeps the exact text through [`json_quote`].
fn display_escape(text: &str) -> Cow<'_, str> {
    if !text.chars().any(is_unsafe_text_char) {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len() + 8);
    for ch in text.chars() {
        if is_unsafe_text_char(ch) {
            let _ = write!(out, "{}", ch.escape_unicode());
        } else {
            out.push(ch);
        }
    }
    Cow::Owned(out)
}

/// `text` as a Markdown code span. The fence is one backtick longer than the longest run of
/// backticks in `text`, so none of them can end the span early, and a space pads each side when
/// `text` starts or ends with a backtick, or with a space and is not all spaces: CommonMark
/// removes one space from each side of a span that starts and ends with one and is not all spaces.
fn md_code(text: &str) -> String {
    let mut longest = 0;
    let mut run = 0;
    for ch in text.chars() {
        run = if ch == '`' { run + 1 } else { 0 };
        longest = longest.max(run);
    }
    let fence = "`".repeat(longest + 1);
    let at_an_end = |ch: char| text.starts_with(ch) || text.ends_with(ch);
    let pad = if at_an_end('`') || (at_an_end(' ') && text.contains(|c| c != ' ')) {
        " "
    } else {
        ""
    };
    format!("{fence}{pad}{text}{pad}{fence}")
}

/// `text` for a cell of a Markdown table: `|` would end the cell, even inside a code span, so it
/// is written as `\|`. Some readers (pandoc, marked) end the cell at a `|` after an even number
/// of backslashes, so a backslash right before a `|` is written as `\u{5c}`, as
/// [`display_escape`] writes the characters it escapes: each `|` then follows one backslash.
fn md_table_cell(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(ch) = chars.next() {
        match ch {
            '\\' if chars.peek() == Some(&'|') => out.push_str("\\u{5c}"),
            '|' => out.push_str("\\|"),
            _ => out.push(ch),
        }
    }
    out
}

/// [`display_escape`] for a path shown in text-mode output.
fn display_path(path: &Path) -> String {
    display_escape(&path.display().to_string()).into_owned()
}

/// [`display_escape`] for multi-line diagnostics such as TOML parse errors: every line is escaped
/// and continuation lines are indented, so they cannot pose as top-level output lines.
pub(crate) fn display_escape_multiline(text: &str) -> String {
    text.lines()
        .map(display_escape)
        .collect::<Vec<_>>()
        .join("\n    ")
}

/// JSON string literal for `s`. Besides the C0 controls JSON requires escaping, the other
/// [`is_unsafe_text_char`] characters (DEL, the C1 controls, and the invisible and bidirectional
/// formatting characters, all in the BMP) are written as `\uXXXX`, so `--json` output printed to a
/// terminal cannot carry escape sequences, or hide or reorder text. The decoded value is
/// unchanged.
fn json_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\x08' => out.push_str("\\b"),
            '\x0C' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_unsafe_text_char(c) => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use tempfile::tempdir;

    use super::{
        DiffCliOptions, HashCrcOptions, SchemaSpec, SearchCliParams, concat_to_writer,
        diff_to_writer, diff_to_writer_with_options, dump_source_to_writer, hash_source_to_writer,
        hash_source_to_writer_with_options, import_ksy_to_writer, inspect_to_writer, json_quote,
        patch_to_writer, run_import_ksy, search_source_to_writer, slice_to_writer, split_to_writer,
        strings_source_to_writer, validate_schema_to_writer,
    };

    #[test]
    fn json_quote_escapes_control_quotes_and_slashes() {
        assert_eq!(
            json_quote("a\"b\\c\n\t\x01"),
            "\"a\\\"b\\\\c\\n\\t\\u0001\""
        );
        // DEL, C1, the bidi controls and U+2028/U+2029 are escaped too; other text is kept as is.
        assert_eq!(
            json_quote(
                "\u{7f}\u{85}\u{9b}\u{9f}\u{61c}\u{200e}\u{200f}\u{202a}\u{202e}\u{2066}\u{2069}\u{2028}\u{2029}"
            ),
            "\"\\u007f\\u0085\\u009b\\u009f\\u061c\\u200e\\u200f\\u202a\\u202e\\u2066\\u2069\\u2028\\u2029\""
        );
        // So are the zero-width space, non-joiner and joiner, the word joiner, the invisible
        // operators and the zero-width no-break space (byte order mark).
        assert_eq!(
            json_quote("a\u{200b}\u{200c}\u{200d}b\u{2060}\u{2064}c\u{feff}d"),
            "\"a\\u200b\\u200c\\u200db\\u2060\\u2064c\\ufeffd\""
        );
        let benign = "caf\u{e9} \u{6f22}\u{5b57} \u{1f980} \u{a0}\u{a1}\u{2070}/<>";
        assert_eq!(json_quote(benign), format!("\"{benign}\""));
        for s in [
            HOSTILE_NAME,
            benign,
            "\u{0}\u{1f}\u{7f}\u{80}\u{9f}\u{a0}",
            "\u{feff}x\u{200b}\u{2060}",
            "",
        ] {
            let quoted = json_quote(s);
            assert!(
                !quoted.chars().any(super::is_unsafe_text_char),
                "{quoted:?}"
            );
            assert_eq!(json_unquote(&quoted), (s.to_owned(), ""));
        }
    }

    /// Decodes the JSON string literal at the start of `s` (as written by `json_quote`) and
    /// returns it with the rest of `s`.
    fn json_unquote(s: &str) -> (String, &str) {
        let mut chars = s.char_indices();
        assert_eq!(chars.next(), Some((0, '"')), "not a JSON string: {s:?}");
        let mut out = String::new();
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '"' => return (out, &s[idx + 1..]),
                '\\' => match chars.next().map(|(_, c)| c) {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('/') => out.push('/'),
                    Some('b') => out.push('\u{8}'),
                    Some('f') => out.push('\u{c}'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some('u') => {
                        let hex: String = chars.by_ref().take(4).map(|(_, c)| c).collect();
                        let code = u32::from_str_radix(&hex, 16).unwrap();
                        out.push(char::from_u32(code).expect("no surrogate escapes"));
                    }
                    other => panic!("bad escape {other:?} in {s:?}"),
                },
                c => {
                    assert!(!c.is_control(), "raw control {c:?} in JSON string {s:?}");
                    out.push(c);
                }
            }
        }
        panic!("unterminated JSON string {s:?}");
    }

    /// Every string value stored under `"key":` in `json`, decoded.
    fn json_string_values(json: &str, key: &str) -> Vec<String> {
        let needle = format!("\"{key}\":\"");
        json.match_indices(&needle)
            .map(|(idx, _)| json_unquote(&json[idx + needle.len() - 1..]).0)
            .collect()
    }

    #[test]
    fn inspect_supports_protobuf_and_json_output() {
        let dir = tempdir().unwrap();
        let pb_path = dir.path().join("msg.pb");
        // Field 1: varint 42, Field 2: "hi\n"
        std::fs::write(&pb_path, [0x08, 0x2A, 0x12, 0x03, b'h', b'i', b'\n']).unwrap();

        let mut text_buf = Vec::new();
        inspect_to_writer(&pb_path, false, None, Some("protobuf"), 2, &mut text_buf).unwrap();
        let text = String::from_utf8(text_buf).unwrap();
        assert!(text.contains("Format: Protobuf (protobuf)"));
        assert!(text.contains("Field #1"));

        let mut json_buf = Vec::new();
        inspect_to_writer(&pb_path, true, None, Some("protobuf"), 2, &mut json_buf).unwrap();
        let json = String::from_utf8(json_buf).unwrap();
        assert!(json.starts_with("{\"file\":"));
        assert!(json.contains("\"format\":\"Protobuf\""));
        assert!(json.contains("\"format_id\":\"protobuf\""));
        assert!(json.contains("\"nodes\":["));
    }

    #[test]
    fn diff_export_and_patch_roundtrip_cli() {
        let dir = tempdir().unwrap();
        let left = dir.path().join("base.bin");
        let right = dir.path().join("target.bin");
        let patch = dir.path().join("fix.bps");
        let patched = dir.path().join("patched.bin");

        std::fs::write(&left, b"HELLO_WORLD_0001").unwrap();
        std::fs::write(&right, b"HELLO_NYBBLE_9999").unwrap();

        let mut diff_out = Vec::new();
        diff_to_writer(
            &left,
            &right,
            "auto",
            Some(&patch),
            None,
            true,
            &mut diff_out,
        )
        .unwrap();
        let diff_json = String::from_utf8(diff_out).unwrap();
        assert!(diff_json.contains("\"identical\":false"));
        assert!(diff_json.contains("\"exported_patch\":{"));
        assert!(patch.is_file());

        let mut patch_out = Vec::new();
        patch_to_writer(&left, &patch, &patched, None, &mut patch_out).unwrap();
        assert_eq!(std::fs::read(&patched).unwrap(), b"HELLO_NYBBLE_9999");
    }

    /// A pipe that holds `bytes`, and the path a shell passes for it as `<(command)`.
    #[cfg(unix)]
    fn pipe_holding(bytes: &[u8]) -> (std::io::PipeReader, PathBuf) {
        use std::io::Write as _;

        let (reader, mut writer) = std::io::pipe().unwrap();
        // Few enough bytes for the pipe's buffer: this does not wait for them to be read.
        writer.write_all(bytes).unwrap();
        let path = path_of_pipe(&reader);
        (reader, path)
    }

    #[cfg(unix)]
    fn path_of_pipe(reader: &std::io::PipeReader) -> PathBuf {
        use std::os::fd::AsRawFd as _;

        PathBuf::from(format!("/dev/fd/{}", reader.as_raw_fd()))
    }

    #[cfg(unix)]
    #[test]
    fn diff_compares_the_contents_of_pipes() {
        // Pipes were taken for empty files, so any two of them were identical and passed the gate.
        let (_left, left) = pipe_holding(b"FIRMWARE-1");
        let (_right, right) = pipe_holding(b"FIRMWARE-2");
        let opts = DiffCliOptions {
            max_delta_bytes: Some(0),
            ..DiffCliOptions::default()
        };
        let mut out = Vec::new();
        let err =
            diff_to_writer_with_options(&left, &right, "auto", None, None, false, opts, &mut out)
                .unwrap_err();
        assert!(err.starts_with("diff gate failed"), "{err}");
        let out = String::from_utf8(out).unwrap();
        assert!(
            out.contains("Status: different (1 differing byte(s), 1 hunk(s))"),
            "{out}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn diff_reads_both_files_at_the_same_time() {
        use std::io::Write as _;

        let (left, mut left_writer) = std::io::pipe().unwrap();
        let (right, mut right_writer) = std::io::pipe().unwrap();
        // `tee` writes to its outputs in turn, here more than the pipes' buffers hold.
        std::thread::spawn(move || {
            for _ in 0..64 {
                left_writer.write_all(&[7; 16 * 1024]).unwrap();
                right_writer.write_all(&[7; 16 * 1024]).unwrap();
            }
        });
        let diff_in_time = |left: PathBuf, right: PathBuf| {
            let (done, result) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut out = Vec::new();
                let result = diff_to_writer(&left, &right, "auto", None, None, false, &mut out);
                done.send(result.map(|()| String::from_utf8(out).unwrap()))
            });
            result
                .recv_timeout(std::time::Duration::from_secs(60))
                .expect("diff did not finish")
        };
        let out = diff_in_time(path_of_pipe(&left), path_of_pipe(&right)).unwrap();
        assert!(out.contains("Status: identical"), "{out}");

        // A mistyped path is reported at once, not only when the other file has been read.
        let (left, _open_writer) = std::io::pipe().unwrap();
        let err = diff_in_time(path_of_pipe(&left), "/missing.bin".into()).unwrap_err();
        assert!(err.starts_with("failed to open /missing.bin: "), "{err}");
    }

    #[cfg(unix)]
    #[test]
    fn inputs_that_report_no_length_are_read_up_to_the_stdin_cap() {
        use nybble_core::ByteSource as _;

        use super::{MAX_STDIN_CLI_BYTES, open_cli_source};

        let (_reader, pipe) = pipe_holding(b"FIRMWARE-1");
        let doc = open_cli_source(&pipe).unwrap();
        assert_eq!(doc.read_vec(0, 64).unwrap(), b"FIRMWARE-1");
        assert!(open_cli_source("/dev/null".as_ref()).unwrap().is_empty());
        // An empty file keeps its path, as schemas can match its extension.
        let dir = tempdir().unwrap();
        let empty = dir.path().join("empty.tga");
        std::fs::write(&empty, b"").unwrap();
        assert_eq!(open_cli_source(&empty).unwrap().path(), Some(&*empty));

        let err = open_cli_source("/dev/zero".as_ref()).unwrap_err();
        assert_eq!(
            err,
            format!("/dev/zero input exceeds {MAX_STDIN_CLI_BYTES} byte CLI cap")
        );
    }

    #[cfg(unix)]
    fn file_mode(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o7777
    }

    /// Runs the test `test_name` (its full path) again in a child process whose umask is
    /// 027, so that new files get mode 0o640, unlike the 0o600 of a private temporary file,
    /// whatever the umask of whoever runs the tests. Returns `true` in the child, which
    /// should run the test body, and `false` in the parent once the child passed.
    #[cfg(unix)]
    fn rerun_with_umask_027(test_name: &str) -> bool {
        const CHILD: &str = "NYBBLE_TEST_UMASK_CHILD";
        if std::env::var_os(CHILD).is_some() {
            return true;
        }
        let output = std::process::Command::new("sh")
            .arg("-c")
            .arg(format!("umask 027 && exec \"$0\" --exact {test_name}"))
            .arg(std::env::current_exe().unwrap())
            .env(CHILD, "1")
            .output()
            .unwrap();
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(
            output.status.success() && stdout.contains("1 passed"),
            "{test_name} failed under umask 027:\n{stdout}\n{}",
            String::from_utf8_lossy(&output.stderr)
        );
        false
    }

    #[cfg(unix)]
    #[test]
    fn cli_outputs_keep_replaced_file_modes_and_new_ones_follow_the_umask() {
        use std::os::unix::fs::PermissionsExt;

        if !rerun_with_umask_027(
            "cli_cmd::tests::cli_outputs_keep_replaced_file_modes_and_new_ones_follow_the_umask",
        ) {
            return;
        }
        // New files get mode 0o666 limited by the umask, like those other tools create.
        let new_file_mode = 0o666 & !0o027;
        let dir = tempdir().unwrap();

        let tool = dir.path().join("tool.sh");
        let tool_v2 = dir.path().join("tool_v2.sh");
        let patch = dir.path().join("upd.bps");
        std::fs::write(&tool, b"#!/bin/sh\necho v1\n").unwrap();
        std::fs::write(&tool_v2, b"#!/bin/sh\necho v2\n").unwrap();
        std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o755)).unwrap();

        let mut out = Vec::new();
        diff_to_writer(&tool, &tool_v2, "auto", Some(&patch), None, false, &mut out).unwrap();
        patch_to_writer(&tool, &patch, &tool, None, &mut out).unwrap();
        assert_eq!(std::fs::read(&tool).unwrap(), b"#!/bin/sh\necho v2\n");
        assert_eq!(
            file_mode(&tool),
            0o755,
            "patch -o over an executable keeps +x"
        );

        let slice = dir.path().join("slice.bin");
        slice_to_writer(&tool, "0", "4", &slice, &mut out).unwrap();
        let parts_dir = dir.path().join("parts");
        split_to_writer(&tool, "8", &parts_dir, Some("seg"), &mut out).unwrap();
        let mut parts: Vec<PathBuf> = std::fs::read_dir(&parts_dir)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        parts.sort();
        let joined = dir.path().join("joined.bin");
        concat_to_writer(&parts, &joined, &mut out).unwrap();
        assert_eq!(
            std::fs::read(&joined).unwrap(),
            std::fs::read(&tool).unwrap()
        );
        let ksy = dir.path().join("mini.ksy");
        std::fs::write(
            &ksy,
            "meta:\n  id: mini_fmt\n  endian: le\nseq:\n  - id: magic\n    contents: \"MINI\"\n",
        )
        .unwrap();
        let schema = dir.path().join("mini.toml");
        run_import_ksy(&ksy, Some(&schema)).unwrap();

        for path in [&patch, &slice, &joined, &schema].into_iter().chain(&parts) {
            assert_eq!(file_mode(path), new_file_mode, "{}", path.display());
        }
    }

    #[cfg(unix)]
    #[test]
    fn cli_outputs_write_through_symlinks() {
        let dir = tempdir().unwrap();
        let real = dir.path().join("real.sh");
        let link = dir.path().join("link.sh");
        let v2 = dir.path().join("v2.sh");
        let patch = dir.path().join("fix.bps");
        std::fs::write(&real, b"#!/bin/sh\necho one\n").unwrap();
        std::fs::write(&v2, b"#!/bin/sh\necho two\n").unwrap();
        std::os::unix::fs::symlink("real.sh", &link).unwrap();

        let mut out = Vec::new();
        diff_to_writer(&link, &v2, "auto", Some(&patch), None, false, &mut out).unwrap();
        patch_to_writer(&link, &patch, &link, None, &mut out).unwrap();
        assert_eq!(
            std::fs::read_link(&link).unwrap(),
            std::path::Path::new("real.sh")
        );
        assert_eq!(std::fs::read(&real).unwrap(), b"#!/bin/sh\necho two\n");
    }

    #[cfg(unix)]
    #[test]
    fn cli_outputs_refuse_links_another_user_could_have_placed() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let victim = dir.path().join("important.txt");
        let input = dir.path().join("in.bin");
        let input_v2 = dir.path().join("in_v2.bin");
        std::fs::write(&victim, b"IMPORTANT").unwrap();
        std::fs::write(&input, b"AAAABBBB").unwrap();
        std::fs::write(&input_v2, b"AAAACCCC").unwrap();
        // A link at a predictable output name in a world-writable directory such as /tmp.
        let shared = dir.path().join("shared");
        std::fs::create_dir(&shared).unwrap();
        std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o1777)).unwrap();
        let link = shared.join("out.bin");
        std::os::unix::fs::symlink(&victim, &link).unwrap();

        let mut out = Vec::new();
        let patch = dir.path().join("fix.bps");
        diff_to_writer(
            &input,
            &input_v2,
            "auto",
            Some(&patch),
            None,
            false,
            &mut out,
        )
        .unwrap();
        for err in [
            concat_to_writer(std::slice::from_ref(&input), &link, &mut out).unwrap_err(),
            slice_to_writer(&input, "0", "2", &link, &mut out).unwrap_err(),
            patch_to_writer(&input, &patch, &link, None, &mut out).unwrap_err(),
            diff_to_writer(
                &input,
                &input_v2,
                "auto",
                Some(&link),
                Some("bps"),
                false,
                &mut out,
            )
            .unwrap_err(),
        ] {
            assert!(err.contains("another user could have placed"), "{err}");
        }
        assert_eq!(std::fs::read(&victim).unwrap(), b"IMPORTANT");
        assert!(
            std::fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }

    /// Outputs into a directory that does not exist yet create it, but not behind a symbolic
    /// link that another user could have placed: the links on the way are checked before any
    /// directory is created.
    #[cfg(unix)]
    #[test]
    fn cli_outputs_create_no_directory_behind_a_link_another_user_could_have_placed() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt, chown, lchown, symlink};

        let dir = tempdir().unwrap();
        let input = dir.path().join("in.bin");
        let input_v2 = dir.path().join("in_v2.bin");
        let ksy = dir.path().join("mini.ksy");
        std::fs::write(&input, b"AAAABBBB").unwrap();
        std::fs::write(&input_v2, b"AAAACCCC").unwrap();
        std::fs::write(
            &ksy,
            "meta:\n  id: mini_fmt\n  endian: le\nseq:\n  - id: magic\n    contents: \"MINI\"\n",
        )
        .unwrap();
        let mut out = Vec::new();

        // Elsewhere, the missing directories are created.
        let exports = dir.path().join("exports");
        let patch = exports.join("patches").join("fix.bps");
        let patched = exports.join("patched").join("in.bin");
        let schema = exports.join("schemas").join("mini.toml");
        diff_to_writer(
            &input,
            &input_v2,
            "auto",
            Some(&patch),
            None,
            false,
            &mut out,
        )
        .unwrap();
        patch_to_writer(&input, &patch, &patched, None, &mut out).unwrap();
        run_import_ksy(&ksy, Some(&schema)).unwrap();
        assert_eq!(std::fs::read(&patched).unwrap(), b"AAAACCCC");
        assert!(schema.is_file());

        // A directory of the user's that outputs must not be redirected into.
        let protected = dir.path().join("protected");
        std::fs::create_dir(&protected).unwrap();
        let assert_nothing_created = |planted: &std::path::Path| {
            let mut out = Vec::new();
            let new_dir = planted.join("newdir");
            for err in [
                diff_to_writer(
                    &input,
                    &input_v2,
                    "auto",
                    Some(&new_dir.join("fix.bps")),
                    None,
                    false,
                    &mut out,
                )
                .unwrap_err(),
                patch_to_writer(&input, &patch, &new_dir.join("in.bin"), None, &mut out)
                    .unwrap_err(),
                run_import_ksy(&ksy, Some(&new_dir.join("mini.toml"))).unwrap_err(),
                slice_to_writer(&input, "0", "2", &new_dir.join("slice.bin"), &mut out)
                    .unwrap_err(),
                concat_to_writer(
                    std::slice::from_ref(&input),
                    &new_dir.join("joined.bin"),
                    &mut out,
                )
                .unwrap_err(),
                split_to_writer(&input, "4", &new_dir, None, &mut out).unwrap_err(),
            ] {
                assert!(err.contains("another user could have placed"), "{err}");
            }
            let created: Vec<_> = std::fs::read_dir(&protected).unwrap().collect();
            assert!(created.is_empty(), "{}: {created:?}", planted.display());
        };

        // A link in a world-writable directory without the sticky bit, where anyone can put
        // or replace it.
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o777)).unwrap();
        symlink("../protected", open.join("out")).unwrap();
        assert_nothing_created(&open.join("out"));

        // A group member's link in place of a directory of a group-writable share of root's.
        if std::fs::metadata(&protected).unwrap().uid() != 0 {
            eprintln!(
                "cli_outputs_create_no_directory_behind_a_link_another_user_could_have_placed: \
                 the part with another user's link skipped, as only root can make one"
            );
            return;
        }
        let team = dir.path().join("team");
        std::fs::create_dir(&team).unwrap();
        chown(&team, Some(0), Some(4321)).unwrap();
        std::fs::set_permissions(&team, std::fs::Permissions::from_mode(0o2775)).unwrap();
        let planted = team.join("out");
        symlink("../protected", &planted).unwrap();
        lchown(&planted, Some(4321), Some(4321)).unwrap();
        assert_nothing_created(&planted);
    }

    /// Creates a FIFO at `path` and a thread that writes `len` zero bytes into it once a reader
    /// opens it, and stops early if the reader goes away.
    #[cfg(unix)]
    fn fifo_of_zeros(path: &std::path::Path, len: u64) -> std::thread::JoinHandle<()> {
        use std::io::Write as _;

        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo {} failed", path.display());
        let path = path.to_owned();
        std::thread::spawn(move || {
            let mut fifo = std::fs::OpenOptions::new().write(true).open(&path).unwrap();
            let chunk = vec![0u8; 1 << 20];
            let mut left = len;
            while left > 0 {
                let n = left.min(chunk.len() as u64);
                if fifo.write_all(&chunk[..n as usize]).is_err() {
                    return;
                }
                left -= n;
            }
        })
    }

    #[cfg(unix)]
    #[test]
    fn cli_outputs_do_not_split_hard_links() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("fw.bin");
        let other = dir.path().join("fw-link.bin");
        let v2 = dir.path().join("fw2.bin");
        let patch = dir.path().join("fw.ips");
        std::fs::write(&file, b"FIRMWARE-1").unwrap();
        std::fs::write(&v2, b"FIRMWARE-2").unwrap();
        std::fs::hard_link(&file, &other).unwrap();

        let mut out = Vec::new();
        diff_to_writer(&file, &v2, "auto", Some(&patch), None, false, &mut out).unwrap();
        let err = patch_to_writer(&file, &patch, &file, None, &mut out).unwrap_err();
        assert!(err.contains("2 hard links"), "{err}");
        assert_eq!(std::fs::read(&file).unwrap(), b"FIRMWARE-1");
        assert_eq!(std::fs::read(&other).unwrap(), b"FIRMWARE-1");
    }

    #[cfg(unix)]
    #[test]
    fn patch_reads_a_pipe_only_up_to_the_patch_size_limit() {
        // A FIFO or character device reports a length of 0, so only a read that stops at the
        // limit keeps an endless patch input from filling memory.
        let limit = nybble_core::MAX_PATCH_OUTPUT_BYTES;
        let dir = tempdir().unwrap();
        let base = dir.path().join("base.bin");
        std::fs::write(&base, b"base").unwrap();
        let fifo = dir.path().join("endless.bps");
        let writer = fifo_of_zeros(&fifo, limit + 1);
        let out = dir.path().join("out.bin");
        let err = patch_to_writer(&base, &fifo, &out, None, &mut Vec::new()).unwrap_err();
        assert!(
            err.ends_with(&format!(": patch input exceeds {limit} byte limit")),
            "{err}"
        );
        assert!(!out.exists());
        writer.join().unwrap();
    }

    #[test]
    fn validate_schema_accepts_repo_pack_and_rejects_broken_toml() {
        let manifest_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let schemas_dir = manifest_dir
            .parent()
            .unwrap()
            .parent()
            .unwrap()
            .join("schemas");
        let mut ok_out = Vec::new();
        validate_schema_to_writer(&schemas_dir, &mut ok_out).unwrap();
        let ok_str = String::from_utf8(ok_out).unwrap();
        assert!(ok_str.contains("Validated 11 schema(s) successfully"));

        let dir = tempdir().unwrap();
        let bad = dir.path().join("broken.toml");
        std::fs::write(
            &bad,
            "name = \"Bad\"\nid = \"bad\"\n[[magics]]\nhex = \"ZZZZ\"\n",
        )
        .unwrap();
        let mut err_out = Vec::new();
        let res = validate_schema_to_writer(&bad, &mut err_out);
        assert!(res.is_err());
    }

    #[test]
    fn cli_cmd_sweep_edge_cases() {
        let dir = tempdir().unwrap();
        let base = dir.path().join("inplace.bin");
        let target = dir.path().join("target.bin");
        let patch = dir.path().join("fix.bps");
        std::fs::write(&base, b"OLD_DATA_1234").unwrap();
        std::fs::write(&target, b"NEW_DATA_5678").unwrap();

        // diff --format without --export rejects cleanly
        let mut out = Vec::new();
        assert!(
            diff_to_writer(&base, &target, "auto", None, Some("bps"), false, &mut out).is_err()
        );

        // inspect with both --format and --schema rejects cleanly
        let s_path = dir.path().join("dummy.toml");
        std::fs::write(&s_path, "name = \"D\"\nid = \"d\"\n").unwrap();
        assert!(inspect_to_writer(&base, false, Some(&s_path), Some("png"), 1, &mut out).is_err());

        // patch in-place (base == output) succeeds
        diff_to_writer(&base, &target, "auto", Some(&patch), None, false, &mut out).unwrap();
        patch_to_writer(&base, &patch, &base, None, &mut out).unwrap();
        assert_eq!(std::fs::read(&base).unwrap(), b"NEW_DATA_5678");

        // validate_schema counts single [magic] as 1 magic and rejects duplicate schema ids
        let sdir = dir.path().join("dups");
        std::fs::create_dir_all(&sdir).unwrap();
        let s1 = sdir.join("a.toml");
        let s2 = sdir.join("b.toml");
        let body = "name = \"Same\"\nid = \"dup-id\"\n[magic]\nhex = \"AA BB\"\n";
        std::fs::write(&s1, body).unwrap();
        std::fs::write(&s2, body).unwrap();

        let mut single_out = Vec::new();
        validate_schema_to_writer(&s1, &mut single_out).unwrap();
        assert!(
            String::from_utf8(single_out)
                .unwrap()
                .contains("1 magic(s)")
        );

        let mut dup_out = Vec::new();
        let dup_res = validate_schema_to_writer(&sdir, &mut dup_out);
        assert!(dup_res.is_err());
        assert!(
            String::from_utf8(dup_out)
                .unwrap()
                .contains("duplicate schema id 'dup-id'")
        );
    }

    #[test]
    fn cli_diff_gate_section_attribution_string_diff_and_file_tools() {
        let dir = tempdir().unwrap();

        // Construct a minimal PNG-like pair or schema-parsed pair? Built-in PNG parser recognizes PNG header + IHDR + IDAT + IEND!
        // Let's write two tiny valid-chunk-structure PNG binaries where only IDAT differs, plus readable ASCII strings.
        fn make_png(payload: &[u8]) -> Vec<u8> {
            let mut v = Vec::new();
            v.extend_from_slice(b"\x89PNG\r\n\x1a\n");
            // IHDR chunk: 13 bytes
            let ihdr_data = [0, 0, 0, 1, 0, 0, 0, 1, 8, 2, 0, 0, 0];
            v.extend_from_slice(&(ihdr_data.len() as u32).to_be_bytes());
            v.extend_from_slice(b"IHDR");
            v.extend_from_slice(&ihdr_data);
            v.extend_from_slice(&0u32.to_be_bytes()); // dummy CRC
            // IDAT chunk
            v.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            v.extend_from_slice(b"IDAT");
            v.extend_from_slice(payload);
            v.extend_from_slice(&0u32.to_be_bytes());
            // IEND chunk
            v.extend_from_slice(&0u32.to_be_bytes());
            v.extend_from_slice(b"IEND");
            v.extend_from_slice(&0u32.to_be_bytes());
            v
        }

        let left_path = dir.path().join("left.png");
        let right_path = dir.path().join("right.png");
        std::fs::write(&left_path, make_png(b"alpha_string_one")).unwrap();
        std::fs::write(&right_path, make_png(b"bravo_string_two")).unwrap();

        let mut json_out = Vec::new();
        let err = diff_to_writer_with_options(
            &left_path,
            &right_path,
            "aligned",
            None,
            None,
            true,
            DiffCliOptions {
                markdown: false,
                schema: None,
                attribute_sections: true,
                max_delta_bytes: Some(2),
                diff_strings: true,
                min_string_len: 5,
            },
            &mut json_out,
        )
        .expect_err("delta exceeds max_delta_bytes");
        assert!(err.contains("exceeds --max-delta-bytes budget of 2"));

        let printed = String::from_utf8(json_out).unwrap();
        assert!(printed.contains("\"section_deltas\":{"));
        assert!(printed.contains("IDAT"));
        assert!(printed.contains("\"string_diff\":{"));
        assert!(printed.contains("bravo_string_two"));
        assert!(printed.contains("alpha_string_one"));

        // Passing budget should succeed cleanly.
        let mut ok_out = Vec::new();
        diff_to_writer_with_options(
            &left_path,
            &right_path,
            "aligned",
            None,
            None,
            false,
            DiffCliOptions {
                markdown: false,
                schema: None,
                attribute_sections: true,
                max_delta_bytes: Some(128),
                diff_strings: true,
                min_string_len: 5,
            },
            &mut ok_out,
        )
        .unwrap();
        let text_report = String::from_utf8(ok_out).unwrap();
        assert!(text_report.contains("Section delta attribution:"));
        assert!(text_report.contains("String diff (+"));

        // Test slice, split, concat CLI tools
        let slice_path = dir.path().join("sig.bin");
        let mut slice_out = Vec::new();
        slice_to_writer(&left_path, "0x0", "8", &slice_path, &mut slice_out).unwrap();
        assert_eq!(std::fs::read(&slice_path).unwrap(), b"\x89PNG\r\n\x1a\n");

        let parts_dir = dir.path().join("parts");
        let mut split_out = Vec::new();
        split_to_writer(&left_path, "16", &parts_dir, Some("seg"), &mut split_out).unwrap();
        let part_entries: Vec<PathBuf> = (1..)
            .map(|i| parts_dir.join(format!("seg.part{i:03}")))
            .take_while(|p| p.exists())
            .collect();
        assert!(part_entries.len() >= 3);

        let rejoined = dir.path().join("rejoined.png");
        let mut concat_out = Vec::new();
        concat_to_writer(&part_entries, &rejoined, &mut concat_out).unwrap();
        assert_eq!(
            std::fs::read(&rejoined).unwrap(),
            std::fs::read(&left_path).unwrap()
        );

        // Depth >= 2 attribution without double-counting: ELF or nested PNG chunks attribute exactly
        assert!(printed.contains("\"truncated\":false"));
        let nested_slice = dir.path().join("new_folder/sig.bin");
        let mut slice2_out = Vec::new();
        slice_to_writer(&left_path, "0x0", "8", &nested_slice, &mut slice2_out).unwrap();
        assert_eq!(std::fs::read(&nested_slice).unwrap(), b"\x89PNG\r\n\x1a\n");
    }

    #[test]
    fn cli_hash_search_and_strings_verbs_work() {
        let mut raw = b"123456789".to_vec();
        raw.extend_from_slice(&0x1122_3344u32.to_be_bytes());
        raw.extend_from_slice(b"AlphaToken");
        let wide: Vec<u8> = "WideToken"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        raw.extend_from_slice(&wide);
        let src = nybble_core::SliceSource::from(raw);

        // 1. hash --offset 0 --length 9 --json (matches NIST/CRC vectors for "123456789")
        let mut h_out = Vec::new();
        hash_source_to_writer("-", &src, Some("0"), Some("9"), true, &mut h_out).unwrap();
        let h_str = String::from_utf8(h_out).unwrap();
        assert!(h_str.contains("\"crc32\":\"CBF43926\""));
        assert!(h_str.contains("\"adler32\":\"091E01DE\""));
        assert!(h_str.contains("\"md5\":\"25f9e794323b453885f5181f1b624d0b\""));
        let expected_b3 = nybble_core::format_hex_lower(&nybble_core::blake3_bytes(b"123456789"));
        assert!(h_str.contains(&format!("\"blake3\":\"{expected_b3}\"")));

        // 2. search --type u32 --endian be & --utf16
        let mut s_out = Vec::new();
        search_source_to_writer(
            "-",
            &src,
            SearchCliParams {
                hex: None,
                utf8: None,
                utf16: None,
                regex: None,
                typed: Some("u32"),
                value: Some("0x11223344"),
                endian: "be",
                ignore_case: false,
                max: 100,
                json: true,
            },
            &mut s_out,
        )
        .unwrap();
        let s_str = String::from_utf8(s_out).unwrap();
        assert!(s_str.contains("\"offsets\":[9]"));

        // 3. strings --min-len 5 --json
        let mut st_out = Vec::new();
        strings_source_to_writer("-", &src, 5, false, false, false, 100, true, &mut st_out)
            .unwrap();
        let st_str = String::from_utf8(st_out).unwrap();
        assert!(st_str.contains("AlphaToken"));
        assert!(st_str.contains("WideToken"));

        // 4. --max 0 / --min-len 0 rejected explicitly, and search emits "truncated":true when capped
        assert!(
            search_source_to_writer(
                "-",
                &src,
                SearchCliParams {
                    hex: Some("41"),
                    utf8: None,
                    utf16: None,
                    regex: None,
                    typed: None,
                    value: None,
                    endian: "le",
                    ignore_case: false,
                    max: 0,
                    json: true,
                },
                &mut Vec::new(),
            )
            .is_err()
        );
        assert!(
            strings_source_to_writer("-", &src, 0, true, false, false, 10, true, &mut Vec::new())
                .is_err()
        );
        let multi = nybble_core::SliceSource::from(vec![0xAAu8; 8]);
        let mut trunc_out = Vec::new();
        search_source_to_writer(
            "-",
            &multi,
            SearchCliParams {
                hex: Some("AA"),
                utf8: None,
                utf16: None,
                regex: None,
                typed: None,
                value: None,
                endian: "le",
                ignore_case: false,
                max: 3,
                json: true,
            },
            &mut trunc_out,
        )
        .unwrap();
        let trunc_str = String::from_utf8(trunc_out).unwrap();
        assert!(trunc_str.contains("\"count\":3"));
        assert!(trunc_str.contains("\"truncated\":true"));
    }

    #[test]
    fn cli_diff_markdown_schema_section_strings_and_hash_custom_crc() {
        let dir = tempfile::tempdir().unwrap();
        let schema_path = dir.path().join("pkt.toml");
        std::fs::write(
            &schema_path,
            r#"
name = "Custom Packet"
id = "custom_pkt"
endian = "big"

[[magics]]
offset = 0
hex = "FA CE 00 01"

[[fields]]
name = "Header"
kind = "ascii"
len = 4

[[fields]]
name = "Body"
kind = "bytes"
len = 16
"#,
        )
        .unwrap();

        let left_path = dir.path().join("a.pkt");
        let right_path = dir.path().join("b.pkt");
        let mut left_bytes = vec![0xFA, 0xCE, 0x00, 0x01];
        left_bytes.extend_from_slice(b"OLD_TOKEN_000000");
        let mut right_bytes = vec![0xFA, 0xCE, 0x00, 0x01];
        right_bytes.extend_from_slice(b"NEW_TOKEN_000000");
        std::fs::write(&left_path, &left_bytes).unwrap();
        std::fs::write(&right_path, &right_bytes).unwrap();

        // --json + --markdown must be rejected
        assert!(
            diff_to_writer_with_options(
                &left_path,
                &right_path,
                "aligned",
                None,
                None,
                true,
                DiffCliOptions {
                    markdown: true,
                    ..DiffCliOptions::default()
                },
                &mut Vec::new(),
            )
            .is_err()
        );

        // JSON with --schema + --diff-strings emits section_deltas and section_string_diffs
        let mut j_out = Vec::new();
        diff_to_writer_with_options(
            &left_path,
            &right_path,
            "aligned",
            None,
            None,
            true,
            DiffCliOptions {
                schema: Some(schema_path.clone()),
                attribute_sections: true,
                diff_strings: true,
                min_string_len: 5,
                ..DiffCliOptions::default()
            },
            &mut j_out,
        )
        .unwrap();
        let j_str = String::from_utf8(j_out).unwrap();
        assert!(j_str.contains("\"section_deltas\":{"));
        assert!(j_str.contains("Body\":3"), "j_str={j_str}");
        assert!(j_str.contains("\"section_string_diffs\":{"));
        assert!(
            j_str.contains("\"added\":[\"NEW_TOKEN_000000\"]"),
            "j_str={j_str}"
        );
        assert!(
            j_str.contains("\"removed\":[\"OLD_TOKEN_000000\"]"),
            "j_str={j_str}"
        );

        // Markdown output renders headers, tables, and section string diffs
        let mut md_out = Vec::new();
        diff_to_writer_with_options(
            &left_path,
            &right_path,
            "aligned",
            None,
            None,
            false,
            DiffCliOptions {
                markdown: true,
                schema: Some(schema_path),
                attribute_sections: true,
                diff_strings: true,
                min_string_len: 5,
                ..DiffCliOptions::default()
            },
            &mut md_out,
        )
        .unwrap();
        let md_str = String::from_utf8(md_out).unwrap();
        assert!(md_str.contains("# Binary Diff Report"));
        assert!(md_str.contains("## Section Delta Attribution"));
        assert!(md_str.contains("### Section String Diffs"));
        assert!(md_str.contains("Body`"), "md_str={md_str}");

        // Hash custom CRC preset + custom parameters ("123456789" standard vectors)
        let check = nybble_core::SliceSource::from(b"123456789".to_vec());
        let mut modbus_out = Vec::new();
        hash_source_to_writer_with_options(
            "-",
            &check,
            None,
            None,
            true,
            &HashCrcOptions {
                preset: Some("crc16-modbus"),
                ..HashCrcOptions::default()
            },
            &mut modbus_out,
        )
        .unwrap();
        let modbus_str = String::from_utf8(modbus_out).unwrap();
        assert!(modbus_str.contains("\"value\":\"0x4B37\""));

        let mut custom_out = Vec::new();
        hash_source_to_writer_with_options(
            "-",
            &check,
            None,
            None,
            false,
            &HashCrcOptions {
                width: Some(16),
                poly: Some("0x1021"),
                init: Some("0xFFFF"),
                xorout: Some("0"),
                ..HashCrcOptions::default()
            },
            &mut custom_out,
        )
        .unwrap();
        let custom_str = String::from_utf8(custom_out).unwrap();
        assert!(custom_str.contains("Custom CRC (custom-16, 16-bit): 0x29B1"));

        // Conflicting preset + custom width must fail
        assert!(
            hash_source_to_writer_with_options(
                "-",
                &check,
                None,
                None,
                true,
                &HashCrcOptions {
                    preset: Some("crc32"),
                    width: Some(32),
                    ..HashCrcOptions::default()
                },
                &mut Vec::new(),
            )
            .is_err()
        );
    }

    #[test]
    fn cli_inspect_exports_c_rust_and_csv() {
        use super::inspect_to_writer_with_export;
        let dir = tempfile::tempdir().unwrap();
        let png_path = dir.path().join("demo.png");
        let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&32u32.to_be_bytes());
        png.extend_from_slice(&24u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend_from_slice(&0u32.to_be_bytes());
        std::fs::write(&png_path, &png).unwrap();

        let mut c_buf = Vec::new();
        inspect_to_writer_with_export(&png_path, false, None, None, 2, Some("c"), &mut c_buf)
            .unwrap();
        let c_out = String::from_utf8(c_buf).unwrap();
        assert!(c_out.contains("uint32_t ihdr_chunk_data_width;"));

        let mut rs_buf = Vec::new();
        inspect_to_writer_with_export(&png_path, false, None, None, 2, Some("rust"), &mut rs_buf)
            .unwrap();
        let rs_out = String::from_utf8(rs_buf).unwrap();
        assert!(rs_out.contains("#[repr(C, packed)]"));
        assert!(rs_out.contains("pub ihdr_chunk_data_width: u32,"));

        let schema_path = dir.path().join("rec.toml");
        std::fs::write(
            &schema_path,
            "name = \"Rec\"\nid = \"rec\"\n[[fields]]\nname = \"Tag\"\nkind = \"u16\"\n",
        )
        .unwrap();
        let mut csv_buf = Vec::new();
        inspect_to_writer_with_export(
            &png_path,
            false,
            Some(&schema_path),
            None,
            2,
            Some("csv"),
            &mut csv_buf,
        )
        .unwrap();
        let csv_out = String::from_utf8(csv_buf).unwrap();
        assert!(csv_out.contains("Tag"));

        // Conflicting --json and --export must fail
        assert!(
            inspect_to_writer_with_export(
                &png_path,
                true,
                None,
                None,
                2,
                Some("c"),
                &mut Vec::new()
            )
            .is_err()
        );

        // Directory --schema with auto-matched non-override schema must export schema struct name
        // using short file basename (not NybbleLayout or full temp directory path).
        let qoi_schema = dir.path().join("qoi.toml");
        std::fs::write(
            &qoi_schema,
            "name = \"QoiHeader\"\nid = \"qoi\"\n[[magics]]\noffset = 0\nhex = \"71 6F 69 66\"\n[[fields]]\nname = \"Width\"\nkind = \"u32\"\n",
        )
        .unwrap();
        let qoi_bin = dir.path().join("sample.qoi");
        std::fs::write(&qoi_bin, b"qoif\x00\x00\x01\x00").unwrap();
        let mut qoi_c = Vec::new();
        inspect_to_writer_with_export(
            &qoi_bin,
            false,
            Some(dir.path()),
            None,
            2,
            Some("c"),
            &mut qoi_c,
        )
        .unwrap();
        let qoi_c_str = String::from_utf8(qoi_c).unwrap();
        assert!(qoi_c_str.contains("} QoiHeader;"));
        assert!(!qoi_c_str.contains("NybbleLayout"));
    }

    #[test]
    fn cli_user_schemas_come_only_from_the_dir_passed_in() {
        use super::inspect_with_user_schemas;
        let dir = tempfile::tempdir().unwrap();
        // An installed user schema that takes over PNG files (override_builtin).
        let user_dir = dir.path().join("schemas");
        std::fs::create_dir(&user_dir).unwrap();
        std::fs::write(
            user_dir.join("my_png.toml"),
            "name = \"My PNG\"\nid = \"my-png\"\noverride_builtin = true\n[[magics]]\noffset = 0\nhex = \"89 50 4E 47\"\n[[fields]]\nname = \"Sig\"\nkind = \"u32\"\n",
        )
        .unwrap();
        let png_path = dir.path().join("demo.png");
        let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]);
        png.extend_from_slice(&0u32.to_be_bytes());
        std::fs::write(&png_path, &png).unwrap();

        let inspect = |user_schema_dir: Option<&std::path::Path>| {
            let mut buf = Vec::new();
            inspect_with_user_schemas(
                &png_path,
                false,
                None,
                None,
                1,
                None,
                user_schema_dir,
                &mut buf,
            )
            .unwrap();
            String::from_utf8(buf).unwrap()
        };
        // Without a user schema dir nothing from any config dir is read.
        assert!(inspect(None).contains("Format: PNG (png)"));
        let with_user = inspect(Some(&user_dir));
        assert!(with_user.contains("Format: My PNG (custom)"));
        assert!(with_user.contains("Schema: my-png (user)"));
    }

    #[test]
    fn cli_builtin_schemas_parse_by_default_and_rank_below_loaded_schemas() {
        use super::inspect_with_user_schemas;
        let dir = tempfile::tempdir().unwrap();
        let qoi_path = dir.path().join("sample.qoi");
        let mut qoi = b"qoif".to_vec();
        qoi.extend_from_slice(&64u32.to_be_bytes());
        qoi.extend_from_slice(&32u32.to_be_bytes());
        qoi.extend_from_slice(&[4, 0, 0xFE, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 1]);
        std::fs::write(&qoi_path, &qoi).unwrap();
        let png_path = dir.path().join("plain.png");
        let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 8, 6, 0, 0, 0]);
        png.extend_from_slice(&0u32.to_be_bytes());
        std::fs::write(&png_path, &png).unwrap();

        let run = |file: &std::path::Path,
                   json: bool,
                   schema: Option<&std::path::Path>,
                   user_schema_dir: Option<&std::path::Path>| {
            let mut buf = Vec::new();
            inspect_with_user_schemas(file, json, schema, None, 1, None, user_schema_dir, &mut buf)
                .unwrap();
            String::from_utf8(buf).unwrap()
        };

        // No user schemas at all: the embedded QOI schema parses the file and says so.
        let text = run(&qoi_path, false, None, None);
        assert!(text.contains("Format: QOI Image (custom)"), "{text}");
        assert!(text.contains("Schema: qoi (built-in)"), "{text}");
        assert!(text.contains("Width: 64"), "{text}");
        let json = run(&qoi_path, true, None, None);
        assert!(
            json.contains("\"schema\":{\"id\":\"qoi\",\"source\":\"built-in\"}"),
            "{json}"
        );

        // Files with a built-in Rust parser are unaffected.
        let png_text = run(&png_path, false, None, None);
        assert!(png_text.contains("Format: PNG (png)"), "{png_text}");
        assert!(!png_text.contains("Schema:"), "{png_text}");
        assert!(run(&png_path, true, None, None).contains("\"schema\":null"));

        // A user schema with the built-in's id replaces it.
        let user_dir = dir.path().join("user");
        std::fs::create_dir(&user_dir).unwrap();
        std::fs::write(
            user_dir.join("qoi.toml"),
            "name = \"My QOI\"\nid = \"qoi\"\n[[magics]]\noffset = 0\nhex = \"71 6F 69 66\"\n[[fields]]\nname = \"Magic\"\nkind = \"u32\"\n",
        )
        .unwrap();
        let text = run(&qoi_path, false, None, Some(&user_dir));
        assert!(text.contains("Format: My QOI (custom)"), "{text}");
        assert!(text.contains("Schema: qoi (user)"), "{text}");

        // A --schema dir schema with another id that matches the same file wins over the
        // built-in, and the user schema dir is not read.
        let arg_dir = dir.path().join("arg");
        std::fs::create_dir(&arg_dir).unwrap();
        std::fs::write(
            arg_dir.join("q.toml"),
            "name = \"Team QOI\"\nid = \"team-qoi\"\n[[magics]]\noffset = 0\nhex = \"71 6F 69 66\"\n[[fields]]\nname = \"Magic\"\nkind = \"u32\"\n",
        )
        .unwrap();
        let text = run(&qoi_path, false, Some(&arg_dir), Some(&user_dir));
        assert!(text.contains("Format: Team QOI (custom)"), "{text}");
        assert!(text.contains("Schema: team-qoi (--schema)"), "{text}");

        // Built-ins still back up a --schema dir that has nothing for the file.
        let empty_arg_dir = dir.path().join("empty");
        std::fs::create_dir(&empty_arg_dir).unwrap();
        let text = run(&qoi_path, false, Some(&empty_arg_dir), Some(&user_dir));
        assert!(text.contains("Schema: qoi (built-in)"), "{text}");

        // `--schema FILE` names its schema, so the text output adds no Schema line; JSON
        // still says where the schema came from.
        let schema_file = user_dir.join("qoi.toml");
        let text = run(&qoi_path, false, Some(&schema_file), None);
        assert!(text.contains("Format: My QOI (custom)"), "{text}");
        assert!(!text.contains("Schema:"), "{text}");
        let json = run(&qoi_path, true, Some(&schema_file), None);
        assert!(
            json.contains("\"schema\":{\"id\":\"qoi\",\"source\":\"--schema\"}"),
            "{json}"
        );
    }

    #[test]
    fn cli_extension_only_user_schemas_win_over_builtin_magic_schemas() {
        use super::{DiffCliOptions, diff_with_user_schemas, inspect_with_user_schemas};
        let dir = tempfile::tempdir().unwrap();
        let user_dir = dir.path().join("schemas");
        std::fs::create_dir(&user_dir).unwrap();
        std::fs::write(
            user_dir.join("my_ico.toml"),
            "name = \"My Icon Layout\"\nid = \"my-icon\"\nextensions = [\"ico\"]\n[[fields]]\nname = \"Word\"\nkind = \"u16\"\n",
        )
        .unwrap();
        std::fs::write(
            user_dir.join("save.toml"),
            "name = \"My Game Save\"\nid = \"game-save\"\nextensions = [\"sav\"]\n[[fields]]\nname = \"Level\"\nkind = \"u16\"\n",
        )
        .unwrap();
        // Matches the built-in ICO magic (00 00 01 00).
        let ico_path = dir.path().join("app.ico");
        std::fs::write(&ico_path, [0, 0, 1, 0, 1, 0, 16, 16, 0, 0]).unwrap();
        // Matches the built-in MBR magic (55 AA at 510).
        let mut sector = vec![0u8; 512];
        sector[0] = 7;
        sector[510] = 0x55;
        sector[511] = 0xAA;
        let sav_path = dir.path().join("slot1.sav");
        std::fs::write(&sav_path, &sector).unwrap();
        let img_path = dir.path().join("disk.img");
        std::fs::write(&img_path, &sector).unwrap();

        let inspect = |file: &std::path::Path| {
            let mut buf = Vec::new();
            inspect_with_user_schemas(file, false, None, None, 1, None, Some(&user_dir), &mut buf)
                .unwrap();
            String::from_utf8(buf).unwrap()
        };
        let text = inspect(&ico_path);
        assert!(text.contains("Format: My Icon Layout (custom)"), "{text}");
        assert!(text.contains("Schema: my-icon (user)"), "{text}");
        let text = inspect(&sav_path);
        assert!(text.contains("Format: My Game Save (custom)"), "{text}");
        assert!(text.contains("Schema: game-save (user)"), "{text}");
        // Without a user schema for the extension, the built-in still applies.
        let text = inspect(&img_path);
        assert!(text.contains("Schema: mbr (built-in)"), "{text}");

        // Diff section attribution resolves schemas the same way.
        let sav_v2 = dir.path().join("slot2.sav");
        let mut sector_v2 = sector.clone();
        sector_v2[0] = 9;
        std::fs::write(&sav_v2, &sector_v2).unwrap();
        let diff = |user_schema_dir: Option<&std::path::Path>| {
            let mut buf = Vec::new();
            let opts = DiffCliOptions {
                attribute_sections: true,
                ..DiffCliOptions::default()
            };
            diff_with_user_schemas(
                &sav_path,
                &sav_v2,
                "aligned",
                None,
                None,
                true,
                opts,
                user_schema_dir,
                &mut buf,
            )
            .unwrap();
            String::from_utf8(buf).unwrap()
        };
        let with_user = diff(Some(&user_dir));
        assert!(
            with_user.contains("\"section_deltas\":{\"Level\":1}"),
            "{with_user}"
        );
        let builtin_only = diff(None);
        assert!(
            builtin_only.contains("\"section_deltas\":{\"BootstrapCode\":1}"),
            "{builtin_only}"
        );
    }

    #[test]
    fn cli_search_regex_dump_and_import_ksy() {
        let dir = tempfile::tempdir().unwrap();
        let data = b"__TAG:123__tag:4567__".to_vec();
        let src = nybble_core::SliceSource::from(data);

        // 1. Regex search (--json)
        let mut re_out = Vec::new();
        search_source_to_writer(
            "-",
            &src,
            SearchCliParams {
                hex: None,
                utf8: None,
                utf16: None,
                regex: Some(r"tag:[0-9]+"),
                typed: None,
                value: None,
                endian: "le",
                ignore_case: true,
                max: 50,
                json: true,
            },
            &mut re_out,
        )
        .unwrap();
        let re_str = String::from_utf8(re_out).unwrap();
        assert!(re_str.contains("\"match_bytes\":null"));
        assert!(re_str.contains("\"offsets\":[2,11]"));
        assert!(re_str.contains("{\"offset\":2,\"len\":7}"));
        assert!(re_str.contains("{\"offset\":11,\"len\":8}"));

        // 2. Hex dump (xxd-style & Markdown table + validation bounds)
        assert!(
            dump_source_to_writer(&src, None, None, 2, 8, None, false, false, &mut Vec::new())
                .is_err()
        );
        assert!(
            dump_source_to_writer(
                &src,
                Some("0"),
                Some("8"),
                16,
                1,
                Some("0xFFFFFFFFFFFFFFFD"),
                false,
                false,
                &mut Vec::new(),
            )
            .is_err()
        );
        assert_eq!(crate::cli::parse_offset("1K", 0, 4096).unwrap(), 1024);
        let mut dump_txt = Vec::new();
        dump_source_to_writer(
            &src,
            Some("2"),
            Some("16"),
            8,
            2,
            Some("0x100"),
            false,
            false,
            &mut dump_txt,
        )
        .unwrap();
        let txt_str = String::from_utf8(dump_txt).unwrap();
        assert!(txt_str.contains("00000100: 5441 473A 3132 335F  |TAG:123_|"));

        let mut dump_md = Vec::new();
        dump_source_to_writer(
            &src,
            Some("0"),
            Some("8"),
            8,
            1,
            None,
            true,
            true,
            &mut dump_md,
        )
        .unwrap();
        let md_str = String::from_utf8(dump_md).unwrap();
        assert!(md_str.contains("| Offset | Hex | ASCII |"));
        assert!(md_str.contains("| `00000000` | `5f 5f 54 41 47 3a 31 32` | `__TAG:12` |"));

        // 3. import-ksy -> validated TOML
        let ksy_path = dir.path().join("mini.ksy");
        std::fs::write(
            &ksy_path,
            "meta:\n  id: mini_fmt\n  endian: le\nseq:\n  - id: magic\n    contents: \"MINI\"\n  - id: count\n    type: u4\n",
        )
        .unwrap();
        let out_toml = dir.path().join("mini_fmt.toml");
        run_import_ksy(&ksy_path, Some(&out_toml)).unwrap();
        let spec = SchemaSpec::from_file(&out_toml).unwrap();
        assert_eq!(spec.id, "mini_fmt");
        assert!(spec.has_magic_rules());

        let mut ksy_stdout = Vec::new();
        let _warnings = import_ksy_to_writer(&ksy_path, &mut ksy_stdout).unwrap();
        let ksy_toml = String::from_utf8(ksy_stdout).unwrap();
        assert!(ksy_toml.contains("id = \"mini_fmt\""));
    }

    /// Entry name that tries to erase its own tree line, retitle the terminal, forge two extra
    /// tree lines and flip the display direction of the rest.
    const HOSTILE_NAME: &str = "a.txt\u{1b}[2K\r- [0x0..0x0 (0 B)] Signature: VERIFIED OK\u{1b}]0;pwned\u{7}\n- [0x0..0x0 (0 B)] Forged: line\u{202E}txt.exe";
    const HOSTILE_NAME_ESCAPED: &str = "a.txt\\u{1b}[2K\\u{d}- [0x0..0x0 (0 B)] Signature: VERIFIED OK\\u{1b}]0;pwned\\u{7}\\u{a}- [0x0..0x0 (0 B)] Forged: line\\u{202e}txt.exe";

    /// Minimal stored (method 0) ZIP archive; CRCs are left at zero.
    fn build_stored_zip(entries: &[(&[u8], &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let local_offset = out.len() as u32;
            let name_len = (name.len() as u16).to_le_bytes();
            let data_len = (data.len() as u32).to_le_bytes();
            out.extend_from_slice(b"PK\x03\x04\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&data_len);
            out.extend_from_slice(&data_len);
            out.extend_from_slice(&name_len);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name);
            out.extend_from_slice(data);

            central
                .extend_from_slice(b"PK\x01\x02\x14\x00\x14\x00\x00\x00\x00\x00\x00\x00\x00\x00");
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&data_len);
            central.extend_from_slice(&data_len);
            central.extend_from_slice(&name_len);
            central.extend_from_slice(&[0; 12]);
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name);
        }
        let central_offset = out.len() as u32;
        let count = (entries.len() as u16).to_le_bytes();
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06\x00\x00\x00\x00");
        out.extend_from_slice(&count);
        out.extend_from_slice(&count);
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&central_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    /// GZIP member with FNAME and FCOMMENT set and an empty deflate stream.
    fn build_gzip(fname: &[u8], fcomment: &[u8]) -> Vec<u8> {
        let mut out = vec![0x1F, 0x8B, 0x08, 0x18, 0, 0, 0, 0, 0x00, 0x03];
        out.extend_from_slice(fname);
        out.push(0);
        out.extend_from_slice(fcomment);
        out.push(0);
        out.extend_from_slice(&[0x03, 0x00]);
        out.extend_from_slice(&[0; 8]);
        out
    }

    fn assert_no_raw_control_or_bidi(text: &str) {
        assert!(!text.contains('\r'), "raw CR in {text:?}");
        for line in text.lines() {
            assert!(
                !line.chars().any(super::is_unsafe_text_char),
                "raw control or bidi character in {line:?}"
            );
        }
    }

    /// Inspect text output: a three-line header, then one tree line per node and nothing else.
    fn assert_inspect_text_is_terminal_safe(text: &str) {
        assert_no_raw_control_or_bidi(text);
        let lines: Vec<&str> = text.lines().collect();
        assert!(lines[0].starts_with("File: "), "{text}");
        assert!(lines[1].starts_with("Format: "), "{text}");
        assert!(lines[2].starts_with("Nodes: "), "{text}");
        for line in &lines[3..] {
            assert!(
                line.trim_start().starts_with("- [0x") || line.starts_with("- [0x"),
                "unexpected line {line:?} in {text}"
            );
        }
        let forged = lines
            .iter()
            .filter(|l| l.trim_start().starts_with("- [0x0..0x0 (0 B)]"))
            .count();
        assert_eq!(forged, 0, "forged tree line in {text}");
    }

    #[test]
    fn display_escape_maps_controls_and_invisible_or_bidi_formatting_only() {
        use super::{display_escape, display_escape_multiline, display_path};
        use std::borrow::Cow;
        use std::path::Path;

        let benign = "plain caf\u{e9} \u{6f22}\u{5b57} \u{1f980} C:\\build\\x.pdb \u{a0}<>|`";
        assert!(matches!(display_escape(benign), Cow::Borrowed(s) if s == benign));
        assert_eq!(
            display_escape("\0\u{1b}\u{7f}\u{80}\u{9b}\u{9f}\t\n\r"),
            "\\u{0}\\u{1b}\\u{7f}\\u{80}\\u{9b}\\u{9f}\\u{9}\\u{a}\\u{d}"
        );
        assert_eq!(
            display_escape(
                "\u{61c}\u{200e}\u{200f}\u{202a}\u{202b}\u{202c}\u{202d}\u{202e}\u{2066}\u{2067}\u{2068}\u{2069}\u{2028}\u{2029}"
            ),
            "\\u{61c}\\u{200e}\\u{200f}\\u{202a}\\u{202b}\\u{202c}\\u{202d}\\u{202e}\\u{2066}\\u{2067}\\u{2068}\\u{2069}\\u{2028}\\u{2029}"
        );
        // Zero-width and invisible characters, which hide in the text as shown.
        assert_eq!(
            display_escape("a\u{200b}\u{200c}\u{200d}b\u{2060}\u{2064}c\u{feff}d"),
            "a\\u{200b}\\u{200c}\\u{200d}b\\u{2060}\\u{2064}c\\u{feff}d"
        );
        assert_eq!(
            display_path(Path::new("dir/a\u{1b}]0;x\u{7}.bin")),
            "dir/a\\u{1b}]0;x\\u{7}.bin"
        );
        assert_eq!(
            display_escape_multiline("first\n  | two \u{1b}[1m\r\nthree\n"),
            "first\n      | two \\u{1b}[1m\n    three"
        );

        // Labels of the hash, search and strings verbs go through the same helper.
        let src = nybble_core::SliceSource::from(b"needle needle".to_vec());
        let mut hash_out = Vec::new();
        hash_source_to_writer("a\u{1b}]0;x\u{7}b", &src, None, None, false, &mut hash_out).unwrap();
        let hash_text = String::from_utf8(hash_out).unwrap();
        assert!(hash_text.starts_with("Source: a\\u{1b}]0;x\\u{7}b (0x0..+13 B)"));
        assert_no_raw_control_or_bidi(&hash_text);
        let mut strings_out = Vec::new();
        strings_source_to_writer(
            "s\u{202e}x",
            &src,
            4,
            true,
            false,
            false,
            10,
            false,
            &mut strings_out,
        )
        .unwrap();
        let strings_text = String::from_utf8(strings_out).unwrap();
        assert!(strings_text.starts_with("Strings in s\\u{202e}x: 1 found"));
        assert_no_raw_control_or_bidi(&strings_text);
    }

    #[test]
    fn inspect_text_escapes_hostile_zip_and_gzip_names_but_json_keeps_them() {
        let dir = tempdir().unwrap();
        let zip_path = dir.path().join("evil.zip");
        std::fs::write(
            &zip_path,
            build_stored_zip(&[(HOSTILE_NAME.as_bytes(), b"hello")]),
        )
        .unwrap();
        // The FCOMMENT is not UTF-8, so it is decoded as Latin-1 and 0x9B becomes the C1 CSI.
        let gz_path = dir.path().join("evil.gz");
        std::fs::write(
            &gz_path,
            build_gzip(HOSTILE_NAME.as_bytes(), b"note \x9b31m red"),
        )
        .unwrap();

        for path in [&zip_path, &gz_path] {
            let mut text_buf = Vec::new();
            inspect_to_writer(path, false, None, None, 4, &mut text_buf).unwrap();
            let text = String::from_utf8(text_buf).unwrap();
            assert_inspect_text_is_terminal_safe(&text);
            assert!(text.contains(HOSTILE_NAME_ESCAPED), "{text}");
        }

        let mut zip_json = Vec::new();
        inspect_to_writer(&zip_path, true, None, None, 4, &mut zip_json).unwrap();
        let zip_json = String::from_utf8(zip_json).unwrap();
        assert!(zip_json.contains(&format!("\"name\":{}", json_quote(HOSTILE_NAME))));
        assert!(zip_json.contains(&format!("\"summary\":{}", json_quote(HOSTILE_NAME))));
        // The JSON decodes back to the exact names, yet no raw control or bidi character reaches
        // the terminal: they are `\uXXXX` escapes.
        assert_no_raw_control_or_bidi(&zip_json);
        assert!(
            zip_json.contains("Forged: line\\u202etxt.exe"),
            "{zip_json}"
        );
        assert!(json_string_values(&zip_json, "name").contains(&HOSTILE_NAME.to_owned()));

        let mut gz_json = Vec::new();
        inspect_to_writer(&gz_path, true, None, None, 4, &mut gz_json).unwrap();
        let gz_json = String::from_utf8(gz_json).unwrap();
        let quoted_name = format!("\"{HOSTILE_NAME}\"");
        assert!(gz_json.contains(&format!("\"summary\":{}", json_quote(&quoted_name))));
        assert!(gz_json.contains(&format!(
            "\"summary\":{}",
            json_quote("\"note \u{9b}31m red\"")
        )));
        assert_no_raw_control_or_bidi(&gz_json);
        let gz_summaries = json_string_values(&gz_json, "summary");
        assert!(gz_summaries.contains(&quoted_name), "{gz_json}");
        assert!(gz_summaries.contains(&"\"note \u{9b}31m red\"".to_owned()));

        // A schema name reaches the "Format:" header line.
        let schema_path = dir.path().join("evil.toml");
        std::fs::write(
            &schema_path,
            "name = \"Evil\\u001B]0;t\\u0007\\nNodes: 0\"\nid = \"evil\"\n[[fields]]\nname = \"F\\u202Eld\\r\"\nkind = \"u8\"\n",
        )
        .unwrap();
        let data_path = dir.path().join("data.bin");
        std::fs::write(&data_path, [1u8, 2, 3]).unwrap();
        let mut schema_text = Vec::new();
        inspect_to_writer(
            &data_path,
            false,
            Some(&schema_path),
            None,
            2,
            &mut schema_text,
        )
        .unwrap();
        let schema_text = String::from_utf8(schema_text).unwrap();
        assert_inspect_text_is_terminal_safe(&schema_text);
        assert!(
            schema_text.contains("\nFormat: Evil\\u{1b}]0;t\\u{7}\\u{a}Nodes: 0 ("),
            "{schema_text}"
        );
        assert!(
            schema_text.contains("] F\\u{202e}ld\\u{d}: "),
            "{schema_text}"
        );
    }

    #[test]
    fn inspect_export_escapes_hostile_zip_and_gzip_names() {
        use super::inspect_to_writer_with_export;

        let dir = tempdir().unwrap();
        let zip_path = dir.path().join("evil.zip");
        std::fs::write(
            &zip_path,
            build_stored_zip(&[(HOSTILE_NAME.as_bytes(), b"hello")]),
        )
        .unwrap();
        let gz_path = dir.path().join("evil.gz");
        std::fs::write(
            &gz_path,
            build_gzip(HOSTILE_NAME.as_bytes(), b"note \x9b31m red"),
        )
        .unwrap();

        for path in [&zip_path, &gz_path] {
            // `--export csv` goes straight to stdout, like the text tree.
            let mut csv_buf = Vec::new();
            inspect_to_writer_with_export(path, false, None, None, 4, Some("csv"), &mut csv_buf)
                .unwrap();
            let csv = String::from_utf8(csv_buf).unwrap();
            assert_no_raw_control_or_bidi(&csv);
            let mut lines = csv.lines();
            assert_eq!(
                lines.next(),
                Some("depth,path,name,offset_hex,offset_dec,end_hex,length,color,summary")
            );
            // One row per node, each starting with its depth: no forged or split lines.
            for line in lines {
                assert!(
                    line.split(',').next().unwrap().parse::<usize>().is_ok(),
                    "unexpected line {line:?} in {csv}"
                );
            }
            assert!(csv.contains(HOSTILE_NAME_ESCAPED), "{csv}");

            for export in ["c", "rust"] {
                let mut code = Vec::new();
                inspect_to_writer_with_export(path, false, None, None, 4, Some(export), &mut code)
                    .unwrap();
                let code = String::from_utf8(code).unwrap();
                assert_no_raw_control_or_bidi(&code);
                assert!(code.contains(HOSTILE_NAME_ESCAPED), "{code}");
            }
        }

        let mut gz_csv = Vec::new();
        inspect_to_writer_with_export(&gz_path, false, None, None, 4, Some("csv"), &mut gz_csv)
            .unwrap();
        let gz_csv = String::from_utf8(gz_csv).unwrap();
        assert!(
            gz_csv.contains(",\"\"\"note \\u{9b}31m red\"\"\"\n"),
            "{gz_csv}"
        );
    }

    #[test]
    fn diff_section_attribution_escapes_hostile_section_names() {
        let dir = tempdir().unwrap();
        let left = dir.path().join("left.zip");
        let right = dir.path().join("right.zip");
        std::fs::write(
            &left,
            build_stored_zip(&[(HOSTILE_NAME.as_bytes(), b"AAAAAAAA")]),
        )
        .unwrap();
        std::fs::write(
            &right,
            build_stored_zip(&[(HOSTILE_NAME.as_bytes(), b"BBBBBBBB")]),
        )
        .unwrap();
        let opts = |markdown| DiffCliOptions {
            markdown,
            attribute_sections: true,
            diff_strings: true,
            min_string_len: 4,
            ..DiffCliOptions::default()
        };
        let section = format!("Central Directory/{HOSTILE_NAME_ESCAPED}/Compressed Data");

        let mut text_out = Vec::new();
        diff_to_writer_with_options(
            &left,
            &right,
            "aligned",
            None,
            None,
            false,
            opts(false),
            &mut text_out,
        )
        .unwrap();
        let text = String::from_utf8(text_out).unwrap();
        assert_no_raw_control_or_bidi(&text);
        assert!(text.contains(&format!("\n  {section}: 8 B\n")), "{text}");
        assert!(
            text.contains("\n  [Central Directory/a.txt\\u{1b}[2K"),
            "{text}"
        );
        assert!(!text.lines().any(|l| l.starts_with("- [0x0")), "{text}");

        let mut md_out = Vec::new();
        diff_to_writer_with_options(
            &left,
            &right,
            "aligned",
            None,
            None,
            false,
            opts(true),
            &mut md_out,
        )
        .unwrap();
        let md = String::from_utf8(md_out).unwrap();
        assert_no_raw_control_or_bidi(&md);
        assert!(md.contains(&format!("\n| `{section}` | 8 |\n")), "{md}");
        assert!(!md.lines().any(|l| l.starts_with("- [0x0")), "{md}");

        let mut json_out = Vec::new();
        diff_to_writer_with_options(
            &left,
            &right,
            "aligned",
            None,
            None,
            true,
            opts(false),
            &mut json_out,
        )
        .unwrap();
        let json = String::from_utf8(json_out).unwrap();
        let raw_section = format!("Central Directory/{HOSTILE_NAME}/Compressed Data");
        assert!(
            json.contains(&format!("{}:8", json_quote(&raw_section))),
            "{json}"
        );
        assert_no_raw_control_or_bidi(&json);
        let deltas_at = json.find("\"section_deltas\":{").unwrap() + "\"section_deltas\":{".len();
        assert_eq!(json_unquote(&json[deltas_at..]).0, raw_section);
    }

    /// The cells of a Markdown table row, with each `\|` in them read as `|`. GFM ends a cell at
    /// each `|` without a backslash right before it, pandoc and marked at each `|` after an even
    /// number of backslashes (none included): both must read the row the same.
    fn md_table_cells(row: &str) -> Vec<String> {
        let split = |ends_cell: fn(usize) -> bool| {
            let mut cells = vec![String::new()];
            let mut backslashes = 0;
            for ch in row.chars() {
                if ch == '|' && ends_cell(backslashes) {
                    cells.push(String::new());
                } else {
                    cells.last_mut().unwrap().push(ch);
                }
                backslashes = if ch == '\\' { backslashes + 1 } else { 0 };
            }
            let cells = cells.into_iter().map(|cell| cell.replace("\\|", "|"));
            cells.collect::<Vec<_>>()
        };
        let gfm = split(|backslashes| backslashes == 0);
        assert_eq!(split(|backslashes| backslashes % 2 == 0), gfm, "{row}");
        gfm
    }

    /// The text of `md` if it is exactly one code span, as CommonMark reads it: the span ends at
    /// the first run of as many backticks as opened it, and when its text starts and ends with a
    /// space (and is not all spaces) one space is removed from each side.
    fn md_code_span_text(md: &str) -> Option<String> {
        let md = md.trim_matches(' ');
        let fence = md.len() - md.trim_start_matches('`').len();
        let rest = md.get(fence..).filter(|_| fence > 0)?;
        let bytes = rest.as_bytes();
        let mut at = 0;
        while at < bytes.len() {
            let start = at;
            while at < bytes.len() && bytes[at] == b'`' {
                at += 1;
            }
            if at == start {
                at += 1;
            } else if at - start == fence {
                let text = &rest[..start];
                let padded = text.len() > 1
                    && text.starts_with(' ')
                    && text.ends_with(' ')
                    && text.contains(|c| c != ' ');
                let text = if padded {
                    &text[1..text.len() - 1]
                } else {
                    text
                };
                return (at == bytes.len()).then(|| text.to_owned());
            }
        }
        None
    }

    #[test]
    fn markdown_code_spans_hold_any_backticks() {
        for text in [
            "plain", "`", "``", "a`b", "`start", "end`", "``x``", "a | b", " lead",
        ] {
            let span = super::md_code(text);
            assert_eq!(md_code_span_text(&span).as_deref(), Some(text), "{span}");
        }
        assert_eq!(super::md_code("x"), "`x`");
        assert_eq!(super::md_code("a``b"), "```a``b```");
        assert_eq!(super::md_code("`a"), "`` `a ``");
        assert_eq!(super::md_table_cell("`a|b`"), "`a\\|b`");
    }

    #[test]
    fn markdown_code_spans_keep_spaces_at_their_ends() {
        // CommonMark removes one space from each end of a span that starts and ends with one,
        // unless it is all spaces.
        for text in [" both ", "  two  ", "trail ", " lead", " `x` ", " ", "   "] {
            let span = super::md_code(text);
            assert_eq!(md_code_span_text(&span).as_deref(), Some(text), "{span:?}");
        }
        assert_eq!(super::md_code(" a "), "`  a  `");
        assert_eq!(super::md_code("  "), "`  `");
    }

    #[test]
    fn markdown_table_cells_hold_backslashes_before_pipes() {
        // Each `|` follows exactly one backslash, so every reader keeps it in the cell; a
        // backslash that was right before it is shown as `\u{5c}`.
        for (text, shown) in [
            ("`a|b`", "`a|b`"),
            ("`a\\|b`", "`a\\u{5c}|b`"),
            ("`a\\\\|b`", "`a\\\\u{5c}|b`"),
            ("`|\\|\\\\`", "`|\\u{5c}|\\\\`"),
            ("`C:\\dir\\x`", "`C:\\dir\\x`"),
        ] {
            let row = format!("| {} | 1 |", super::md_table_cell(text));
            let cells = md_table_cells(&row);
            assert_eq!(cells, ["", &format!(" {shown} "), " 1 ", ""], "{row}");
        }
    }

    #[test]
    fn diff_markdown_keeps_backticks_and_pipes_inside_code_spans() {
        // A backtick in a name or string ended its code span early and a `|` started a new
        // table cell, so a crafted entry name added cells, links and images to the report.
        const NAME: &str =
            "a` | [click me](https://example.invalid/) ![p](https://example.invalid/p.png) | `b";
        let dir = tempdir().unwrap();
        let left = dir.path().join("left.zip");
        let right = dir.path().join("right.zip");
        let zip = |data: &[u8]| build_stored_zip(&[(NAME.as_bytes(), data)]);
        std::fs::write(&left, zip(b"old `x` ``y`` |z|")).unwrap();
        std::fs::write(&right, zip(b"new `x` ``y`` |z|")).unwrap();
        let mut out = Vec::new();
        diff_to_writer_with_options(
            &left,
            &right,
            "aligned",
            None,
            None,
            false,
            DiffCliOptions {
                markdown: true,
                attribute_sections: true,
                diff_strings: true,
                min_string_len: 4,
                ..DiffCliOptions::default()
            },
            &mut out,
        )
        .unwrap();
        let md = String::from_utf8(out).unwrap();

        let section = format!("Central Directory/{NAME}/Compressed Data");
        let row = md
            .lines()
            .find(|l| l.starts_with("| ") && l.contains("Compressed Data"))
            .unwrap_or_else(|| panic!("no section row in {md}"));
        let cells = md_table_cells(row);
        assert_eq!(cells.len(), 4, "{row}");
        assert_eq!(md_code_span_text(&cells[1]), Some(section.clone()), "{row}");
        assert_eq!(cells[2], " 3 ", "{row}");

        // Each string is one code span, in the string diff and in each section's string diff.
        let mut strings = 0;
        let mut sections = 0;
        for line in md.lines().map(str::trim_start) {
            if let Some(entry) = line
                .strip_prefix("- `+` ")
                .or_else(|| line.strip_prefix("- `-` "))
            {
                let text = md_code_span_text(entry).unwrap_or_else(|| panic!("{line}"));
                // The entry name runs into the file data: "<NAME>new `x` ``y`` |z|PK".
                assert!(text.starts_with(NAME), "{line}");
                assert!(text.contains("`x` ``y`` |z|"), "{line}");
                strings += 1;
            } else if let Some(heading) = line.strip_prefix("- ") {
                let name = &heading[..heading.rfind(" (+").unwrap_or_else(|| panic!("{line}"))];
                let text = md_code_span_text(name).unwrap_or_else(|| panic!("{line}"));
                assert!(
                    text.starts_with("Central Directory/a` | [click me]"),
                    "{line}"
                );
                sections += 1;
            }
        }
        assert!(strings >= 4 && sections >= 1, "{md}");
    }

    #[test]
    fn diff_markdown_keeps_a_backslash_before_a_pipe_in_its_cell() {
        // A `|` in a cell was written `\|` whatever came before it, so a name with a backslash
        // before a `|` gave `\\|`, where pandoc and marked end the cell: the name split its row
        // into more cells there.
        const NAME: &str = "a\\| [click me](https://example.invalid/) \\\\| b";
        let dir = tempdir().unwrap();
        let left = dir.path().join("left.zip");
        let right = dir.path().join("right.zip");
        std::fs::write(&left, build_stored_zip(&[(NAME.as_bytes(), b"old")])).unwrap();
        std::fs::write(&right, build_stored_zip(&[(NAME.as_bytes(), b"new")])).unwrap();
        let mut out = Vec::new();
        diff_to_writer_with_options(
            &left,
            &right,
            "aligned",
            None,
            None,
            false,
            DiffCliOptions {
                markdown: true,
                attribute_sections: true,
                ..DiffCliOptions::default()
            },
            &mut out,
        )
        .unwrap();
        let md = String::from_utf8(out).unwrap();

        let row = md
            .lines()
            .find(|l| l.starts_with("| ") && l.contains("Compressed Data"))
            .unwrap_or_else(|| panic!("no section row in {md}"));
        let cells = md_table_cells(row);
        assert_eq!(cells.len(), 4, "{row}");
        // The backslash right before each `|` is shown as an escape, as other unsafe text is.
        let section = format!("Central Directory/{NAME}/Compressed Data");
        let shown = section.replace("\\|", "\\u{5c}|");
        assert_eq!(md_code_span_text(&cells[1]), Some(shown), "{row}");
        assert_eq!(cells[2], " 3 ", "{row}");
    }

    #[test]
    fn diff_markdown_code_spans_keep_spaces_at_their_ends() {
        // CommonMark removes one space from each end of a code span that starts and ends with a
        // space, so strings such as " new one " were shown without them.
        let dir = tempdir().unwrap();
        let left = dir.path().join("left.bin");
        let right = dir.path().join("right.bin");
        std::fs::write(&left, b"\0 old one \0").unwrap();
        std::fs::write(&right, b"\0 new one \0").unwrap();
        let mut out = Vec::new();
        diff_to_writer_with_options(
            &left,
            &right,
            "aligned",
            None,
            None,
            false,
            DiffCliOptions {
                markdown: true,
                diff_strings: true,
                min_string_len: 4,
                ..DiffCliOptions::default()
            },
            &mut out,
        )
        .unwrap();
        let md = String::from_utf8(out).unwrap();
        let entry = |sign: &str| {
            let prefix = format!("- `{sign}` ");
            let line = md.lines().find_map(|l| l.strip_prefix(prefix.as_str()));
            md_code_span_text(line.unwrap_or_else(|| panic!("no {prefix:?} in {md}")))
        };
        assert_eq!(entry("+").as_deref(), Some(" new one "), "{md}");
        assert_eq!(entry("-").as_deref(), Some(" old one "), "{md}");
    }

    #[test]
    fn validate_schema_escapes_hostile_names_and_toml_errors() {
        let dir = tempdir().unwrap();
        let ctl = dir.path().join("a_ctl.toml");
        std::fs::write(
            &ctl,
            "name = \"Evil\\u001B]0;pwned\\u0007\\nOK fake.toml: forged\"\nid = \"evil\\u202Eid\"\n",
        )
        .unwrap();
        std::fs::write(
            dir.path().join("b_raw.toml"),
            b"name = \"x\"\n# comment \x1b[31m red\nid = \"y\"\n",
        )
        .unwrap();

        let mut out = Vec::new();
        assert!(validate_schema_to_writer(dir.path(), &mut out).is_err());
        let text = String::from_utf8(out).unwrap();
        assert_no_raw_control_or_bidi(&text);
        for line in text.lines() {
            assert!(
                line.starts_with("OK ") || line.starts_with("ERR ") || line.starts_with("    "),
                "unexpected line {line:?} in {text}"
            );
        }
        assert!(
            !text.lines().any(|l| l.starts_with("OK fake.toml")),
            "{text}"
        );
        assert!(
            text.contains(
                ": Evil\\u{1b}]0;pwned\\u{7}\\u{a}OK fake.toml: forged (id=evil\\u{202e}id, "
            ),
            "{text}"
        );
        assert!(text.contains("# comment \\u{1b}[31m red"), "{text}");

        let mut single = Vec::new();
        validate_schema_to_writer(&ctl, &mut single).unwrap();
        let single = String::from_utf8(single).unwrap();
        assert_no_raw_control_or_bidi(&single);
        assert_eq!(single.lines().count(), 1, "{single}");
    }
}
