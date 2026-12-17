use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::io::Read as _;
use std::path::Path;
use std::rc::Rc;

use thiserror::Error;

use crate::schema::{
    MAX_EXTENSION_BYTES, MAX_EXTENSIONS, MAX_LABEL_BYTES, MAX_SCHEMA_ID_BYTES,
    MAX_SCHEMA_NAME_BYTES, SchemaError, SchemaSpec,
};
use crate::text::is_unsafe_text_char;

const MAX_KSY_DEPTH: usize = 6;
/// Deepest YAML nesting (block indentation plus `[`/`{` flow levels) the YAML subset parser accepts.
const MAX_YAML_DEPTH: usize = 64;
/// Largest `.ksy` file [`import_ksy_file`] reads.
const MAX_KSY_FILE_BYTES: u64 = 4 * 1024 * 1024;
/// Lower bound on the rendered size of one field (`{ name = "", kind = "u8" }`) besides its name.
const MIN_RENDERED_FIELD_BYTES: usize = 24;
/// Licenses a converted schema can be redistributed under as part of `MIT OR Apache-2.0` without
/// further review. Any other `meta.license` (or a missing one) gets a warning.
const COMPATIBLE_KSY_LICENSES: &[&str] = &[
    "CC0-1.0",
    "MIT",
    "MIT-0",
    "Apache-2.0",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "0BSD",
    "ISC",
    "Zlib",
    "Unlicense",
];
/// Most provenance comment lines (source, license, references, copyright) copied into a schema.
const MAX_PROVENANCE_LINES: usize = 32;
/// Longest provenance comment line, in characters.
const MAX_PROVENANCE_LINE_CHARS: usize = 200;
/// Most different fields (name and enum) named in the warning about enum labels left out by the
/// enum-entry cap.
const MAX_NAMED_ENUM_OMISSIONS: usize = 5;
/// Most characters of a line or value of the `.ksy` file that a parse error quotes.
const MAX_ERROR_QUOTE_CHARS: usize = 100;

/// Caps on what one conversion may produce. User types are expanded inline at every use and every
/// enum-typed field renders its whole enum, so without them a few KiB of `.ksy` can describe a
/// schema of many GiB.
#[derive(Debug, Clone, Copy)]
struct KsyLimits {
    /// Fields in the converted schema, bitfield members included.
    max_fields: usize,
    /// Enum entries rendered into fields, in total. A field whose enum would take the total over
    /// this is rendered without labels, with a warning; a later field with a smaller enum may
    /// still keep its labels.
    max_enum_entries: usize,
    /// Size of the rendered TOML. At most the schema loader's file size cap, so that every
    /// imported schema can be loaded again.
    max_output_bytes: usize,
    /// Approximate bytes of YAML re-read to expand user types.
    max_expansion_work: usize,
}

const KSY_LIMITS: KsyLimits = KsyLimits {
    max_fields: 16_384,
    max_enum_entries: 65_536,
    max_output_bytes: 4 * 1024 * 1024,
    max_expansion_work: 64 * 1024 * 1024,
};

/// Errors produced when converting a Kaitai Struct (`.ksy`) specification to Nybble `.toml`.
#[derive(Debug, Error)]
pub enum KsyError {
    /// Underlying filesystem error.
    #[error("Kaitai schema I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// YAML syntax or structure error in the `.ksy` input. It quotes at most 100 characters of
    /// the offending line or value.
    #[error("Kaitai YAML parse error: {0}")]
    YamlParse(String),
    /// Generated TOML failed Nybble schema validation.
    #[error("generated TOML schema invalid: {0}")]
    SchemaValidation(#[from] SchemaError),
    /// The `.ksy` file, or the schema converted from it, exceeds a size limit.
    #[error("Kaitai schema too large: {0}")]
    TooLarge(String),
}

/// Result of importing a `.ksy` specification into Nybble declarative TOML.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KsyImportReport {
    /// Normalized Nybble schema `id`.
    pub id: String,
    /// Human-readable schema `name`.
    pub name: String,
    /// Generated declarative Nybble `.toml` source (validated via [`SchemaSpec::from_toml`]).
    pub toml: String,
    /// Number of top-level fields converted.
    pub field_count: usize,
    /// Non-fatal conversion notes for dynamic `.ksy` features omitted or approximated, and for a
    /// `meta.license` that is missing or not known to be compatible with `MIT OR Apache-2.0`.
    /// The [`is_unsafe_text_char`] characters (controls, and zero-width, invisible and
    /// bidirectional formatting characters) in text quoted from the `.ksy` file are written as
    /// `\u{..}` escapes.
    pub warnings: Vec<String>,
}

/// Reads and converts a `.ksy` file from disk into a validated Nybble `.toml` schema.
///
/// Files larger than 4 MiB are rejected with [`KsyError::TooLarge`] without being read in full.
pub fn import_ksy_file(path: impl AsRef<Path>) -> Result<KsyImportReport, KsyError> {
    let too_large = || {
        KsyError::TooLarge(format!(
            "the .ksy file is larger than {MAX_KSY_FILE_BYTES} bytes"
        ))
    };
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > MAX_KSY_FILE_BYTES {
        return Err(too_large());
    }
    // FIFOs and character devices report a length of 0, so the read itself is bounded too.
    let mut raw = Vec::new();
    file.take(MAX_KSY_FILE_BYTES + 1).read_to_end(&mut raw)?;
    if raw.len() as u64 > MAX_KSY_FILE_BYTES {
        return Err(too_large());
    }
    let src = String::from_utf8(raw).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        )
    })?;
    import_ksy_to_toml(&src)
}

/// Converts a Kaitai Struct (`.ksy`) YAML specification string into a validated Nybble `.toml` schema.
/// A byte order mark at the start of `ksy_src` is ignored.
///
/// Fails with [`KsyError::TooLarge`] if the converted schema would have more than 16,384 fields or
/// 4 MiB of TOML, or if expanding user types, which are inlined at every use, would re-read more
/// than 64 MiB of YAML. A field whose enum labels would take the total past 65,536 entries is
/// converted without them, and a warning names the first few such fields.
pub fn import_ksy_to_toml(ksy_src: &str) -> Result<KsyImportReport, KsyError> {
    import_ksy_with_limits(ksy_src, KSY_LIMITS)
}

fn import_ksy_with_limits(ksy_src: &str, limits: KsyLimits) -> Result<KsyImportReport, KsyError> {
    let converted = convert_ksy(ksy_src, limits)?;
    let toml = render_toml(&converted);
    if toml.len() > limits.max_output_bytes {
        return Err(output_too_large(limits.max_output_bytes));
    }
    SchemaSpec::from_toml(&toml)?;

    Ok(KsyImportReport {
        id: converted.id,
        name: converted.name,
        toml,
        field_count: converted.fields.len(),
        warnings: converted.warnings,
    })
}

/// A `.ksy` spec converted to the parts of a schema, before they are rendered as TOML.
#[derive(Debug)]
struct ConvertedKsy {
    id: String,
    name: String,
    endian: &'static str,
    extensions: Vec<String>,
    magics: Vec<(u64, Vec<u8>)>,
    fields: Vec<TomlField>,
    /// Source, license and attribution lines, kept as comments.
    provenance: Vec<String>,
    warnings: Vec<String>,
}

/// Converts a `.ksy` spec to the parts of a schema. Fields, notes and enum labels are charged to
/// `limits.max_output_bytes` as they are produced, so a schema far too large to render fails here,
/// before any of it is rendered. The charges are only a lower bound on the rendered size (escapes,
/// for one, take more room than the characters they stand for), so [`import_ksy_with_limits`]
/// checks the size of the rendered TOML again.
fn convert_ksy(ksy_src: &str, limits: KsyLimits) -> Result<ConvertedKsy, KsyError> {
    // A byte order mark is not part of the YAML: left in, it would start the first key.
    let ksy_src = ksy_src.strip_prefix('\u{FEFF}').unwrap_or(ksy_src);
    let root = parse_yaml(ksy_src)?;
    let YamlValue::Map(root_entries) = &root else {
        return Err(KsyError::YamlParse(
            "expected top-level YAML mapping in .ksy file".to_owned(),
        ));
    };

    let meta = map_get(root_entries, "meta");
    let mut warnings = Vec::new();
    let raw_id = meta
        .and_then(|m| map_get_str(m, "id"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("imported_ksy");
    let mut id = normalize_id(raw_id);
    if id.len() > MAX_SCHEMA_ID_BYTES {
        // `normalize_id` keeps only ASCII, so any length is a character boundary.
        id.truncate(MAX_SCHEMA_ID_BYTES);
        id.truncate(id.trim_end_matches('_').len());
        warnings.push(format!(
            "shortened `meta.id` to the schema limit of {MAX_SCHEMA_ID_BYTES} bytes"
        ));
    }
    let name = match meta
        .and_then(|m| map_get_str(m, "title"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(title) if title.len() > MAX_SCHEMA_NAME_BYTES => {
            let mut end = MAX_SCHEMA_NAME_BYTES;
            while !title.is_char_boundary(end) {
                end -= 1;
            }
            warnings.push(format!(
                "shortened `meta.title` to the schema limit of {MAX_SCHEMA_NAME_BYTES} bytes"
            ));
            title[..end].trim_end().to_owned()
        }
        Some(title) => title.to_owned(),
        None => humanize_ident(&id),
    };

    let provenance = ksy_provenance(ksy_src, meta, &mut warnings);
    let endian = match meta.and_then(|m| match m {
        YamlValue::Map(entries) => map_get(entries, "endian"),
        _ => None,
    }) {
        Some(YamlValue::Str(s)) if s.trim() == "be" => "big",
        Some(YamlValue::Str(s)) if s.trim() == "le" => "little",
        Some(YamlValue::Map(_)) => {
            warnings.push("dynamic `meta.endian` expression defaulted to little-endian".to_owned());
            "little"
        }
        _ => {
            warnings.push("meta.endian omitted; defaulted to little-endian".to_owned());
            "little"
        }
    };
    let bit_endian_le = matches!(meta.and_then(|m| map_get_str(m, "bit-endian")), Some("le"));

    let mut extensions = Vec::new();
    let mut extensions_dropped = 0usize;
    let mut add_extension = |raw: &str| {
        if let Some(clean) = normalize_ext(raw) {
            if clean.len() <= MAX_EXTENSION_BYTES && extensions.len() < MAX_EXTENSIONS {
                extensions.push(clean);
            } else {
                extensions_dropped += 1;
            }
        }
    };
    if let Some(ext_val) = meta.and_then(|m| match m {
        YamlValue::Map(entries) => map_get(entries, "file-extension"),
        _ => None,
    }) {
        match ext_val {
            YamlValue::Str(s) => add_extension(s),
            YamlValue::Seq(items) => {
                for item in items {
                    if let Some(s) = item.as_scalar_string() {
                        add_extension(&s);
                    }
                }
            }
            _ => {}
        }
    }
    if extensions_dropped > 0 {
        warnings.push(format!(
            "dropped {extensions_dropped} `meta.file-extension` value(s): a schema may declare at \
             most {MAX_EXTENSIONS} extensions of at most {MAX_EXTENSION_BYTES} bytes each"
        ));
    }

    if map_get(root_entries, "instances").is_some() {
        warnings.push(
            "skipped `instances` (offset/expression evaluation is non-declarative)".to_owned(),
        );
    }
    if map_get(root_entries, "params").is_some() {
        warnings.push("skipped parameterized top-level `params`".to_owned());
    }

    let mut labels_shortened = 0usize;
    let enums = parse_enums(map_get(root_entries, "enums"), &mut labels_shortened);
    let types = parse_types(map_get(root_entries, "types"), &mut labels_shortened);
    if labels_shortened > 0 {
        warnings.push(format!(
            "shortened {labels_shortened} enum label(s) to the schema limit of \
             {MAX_LABEL_BYTES} bytes"
        ));
    }
    let mut magics: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut ctx = ConvertCtx {
        default_endian: endian,
        bit_endian_le,
        root_enums: &enums,
        root_types: &types,
        warnings: &mut warnings,
        magics: &mut magics,
        limits,
        fields_emitted: 0,
        enum_entries_emitted: 0,
        enums_omitted: 0,
        named_enum_omissions: Vec::new(),
        output_bytes: 0,
        expansion_work: 0,
    };

    let seq_items = map_get(root_entries, "seq")
        .and_then(|v| match v {
            YamlValue::Seq(items) => Some(items.as_slice()),
            _ => None,
        })
        .unwrap_or(&[]);

    let mut active_types = Vec::new();
    let fields = convert_seq_items(
        &mut ctx,
        seq_items,
        true,
        0,
        &enums,
        &types,
        &mut active_types,
    )?;
    let enums_omitted = ctx.enums_omitted;
    let named_enum_omissions = std::mem::take(&mut ctx.named_enum_omissions);

    if enums_omitted > 0 {
        let named: Vec<String> = named_enum_omissions
            .iter()
            .map(EnumOmission::describe)
            .collect();
        let mut note = format!(
            "omitted enum labels from {enums_omitted} field(s) whose enum would take the \
             converted schema over {} enum entries: {}",
            limits.max_enum_entries,
            named.join(", ")
        );
        let unnamed = enums_omitted - named_enum_omissions.iter().map(|o| o.count).sum::<usize>();
        if unnamed > 0 {
            write!(note, " and {unnamed} more").expect("writing to String");
        }
        warnings.push(note);
    }
    if fields.is_empty() && magics.is_empty() {
        warnings.push("no convertible `seq` fields found; emitted minimal schema".to_owned());
    }
    // `SchemaSpec::matches_with_path` AND-requires both magic and extension when both are present,
    // which prevents auto-detection on stdin (`-`), virtual slices, and renamed files.
    if !magics.is_empty() && !extensions.is_empty() {
        warnings.push(format!(
            "omitted `extensions = {:?}` because `[[magics]]` enables extension-independent auto-detect",
            extensions
        ));
        extensions.clear();
    }
    // `warn` has escaped the notes made during conversion; this covers the others.
    let warnings = warnings.into_iter().map(escape_note).collect();

    Ok(ConvertedKsy {
        id,
        name,
        endian,
        extensions,
        magics,
        fields,
        provenance,
        warnings,
    })
}

fn render_toml(schema: &ConvertedKsy) -> String {
    let mut out = String::new();
    writeln!(out, "# Converted from Kaitai Struct (.ksy) specification")
        .expect("writing to String");
    for line in &schema.provenance {
        writeln!(out, "# {}", sanitize_comment(line)).expect("writing to String");
    }
    for w in &schema.warnings {
        writeln!(out, "# NOTE: {}", sanitize_comment(w)).expect("writing to String");
    }
    writeln!(out, "name = \"{}\"", escape_toml(&schema.name)).expect("writing to String");
    writeln!(out, "id = \"{}\"", escape_toml(&schema.id)).expect("writing to String");
    writeln!(out, "endian = \"{}\"", schema.endian).expect("writing to String");
    if !schema.extensions.is_empty() {
        let joined: Vec<String> = schema
            .extensions
            .iter()
            .map(|e| format!("\"{}\"", escape_toml(e)))
            .collect();
        writeln!(out, "extensions = [{}]", joined.join(", ")).expect("writing to String");
    }
    writeln!(out).expect("writing to String");

    for (offset, bytes) in &schema.magics {
        let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02X}")).collect();
        writeln!(out, "[[magics]]").expect("writing to String");
        writeln!(out, "offset = {offset}").expect("writing to String");
        writeln!(out, "hex = \"{}\"", hex.join(" ")).expect("writing to String");
        writeln!(out).expect("writing to String");
    }

    for field in &schema.fields {
        write_toml_top_field(&mut out, field);
    }
    out
}

#[derive(Debug, Clone)]
enum YamlValue {
    Null,
    Bool(bool),
    Int(i128),
    Str(String),
    ByteStr { text: String, raw: Vec<u8> },
    Seq(Vec<YamlValue>),
    Map(Vec<(String, YamlValue)>),
}

impl YamlValue {
    fn as_scalar_string(&self) -> Option<String> {
        match self {
            Self::Str(s) => Some(s.clone()),
            Self::ByteStr { text, .. } => Some(text.clone()),
            Self::Int(n) => Some(n.to_string()),
            Self::Bool(b) => Some(b.to_string()),
            Self::Null | Self::Seq(_) | Self::Map(_) => None,
        }
    }

    fn as_int(&self) -> Option<i128> {
        match self {
            Self::Int(n) => Some(*n),
            Self::Str(s) => parse_yaml_int(s),
            Self::ByteStr { text, .. } => parse_yaml_int(text),
            _ => None,
        }
    }

    fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(*b),
            Self::Str(s) => match s.trim().to_ascii_lowercase().as_str() {
                "true" => Some(true),
                "false" => Some(false),
                _ => None,
            },
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
struct YamlLine {
    line_no: usize,
    indent: usize,
    text: String,
}

fn parse_yaml(src: &str) -> Result<YamlValue, KsyError> {
    let mut lines = Vec::new();
    let raw_lines: Vec<&str> = src.lines().collect();
    let mut i = 0usize;
    while i < raw_lines.len() {
        let raw = raw_lines[i].strip_suffix('\r').unwrap_or(raw_lines[i]);
        let indent = raw.bytes().take_while(|&b| b == b' ').count();
        if raw.as_bytes().get(indent) == Some(&b'\t') {
            return Err(KsyError::YamlParse(format!(
                "line {}: tabs are not supported for indentation",
                i + 1
            )));
        }
        let cleaned = strip_yaml_comment(&raw[indent..]).trim_end();
        if cleaned.is_empty() || cleaned == "---" || cleaned == "..." {
            i += 1;
            continue;
        }
        // Detect block scalar (`|` or `>` with optional indent/chomp) cleanly, including `- key: |`.
        if let Some((is_seq_entry, key_prefix)) = split_block_scalar_header(cleaned) {
            let content_base_indent = if is_seq_entry { indent + 2 } else { indent };
            lines.push(YamlLine {
                line_no: i + 1,
                indent,
                text: format!("{key_prefix} \"\""),
            });
            i += 1;
            while i < raw_lines.len() {
                let next_raw = raw_lines[i].strip_suffix('\r').unwrap_or(raw_lines[i]);
                if next_raw.trim().is_empty() {
                    i += 1;
                    continue;
                }
                let next_indent = next_raw.bytes().take_while(|&b| b == b' ').count();
                if next_indent > content_base_indent {
                    i += 1;
                } else {
                    break;
                }
            }
            continue;
        }
        lines.push(YamlLine {
            line_no: i + 1,
            indent,
            text: cleaned.to_owned(),
        });
        i += 1;
    }

    if lines.is_empty() {
        return Err(KsyError::YamlParse("empty YAML input".to_owned()));
    }
    let (val, next_idx) = parse_yaml_block(&lines, 0, lines[0].indent, 0)?;
    if next_idx < lines.len() {
        return Err(KsyError::YamlParse(format!(
            "unexpected trailing YAML content at line {}",
            lines[next_idx].line_no
        )));
    }
    Ok(val)
}

fn is_valid_block_scalar_indicator(rhs: &str) -> bool {
    let mut chars = rhs.trim().chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if !matches!(first, '|' | '>') {
        return false;
    }
    let mut saw_chomp = false;
    let mut saw_digit = false;
    for c in chars {
        if matches!(c, '+' | '-') && !saw_chomp {
            saw_chomp = true;
        } else if ('1'..='9').contains(&c) && !saw_digit {
            saw_digit = true;
        } else {
            return false;
        }
    }
    true
}

fn split_block_scalar_header(cleaned: &str) -> Option<(bool, String)> {
    let (is_seq, body) = if let Some(rest) = cleaned.strip_prefix("- ") {
        (true, rest.trim_start())
    } else {
        (false, cleaned)
    };
    let (key, rhs) = split_yaml_key_val(body)?;
    if is_valid_block_scalar_indicator(rhs) {
        let prefix = if is_seq {
            format!("- {key}:")
        } else {
            format!("{key}:")
        };
        Some((is_seq, prefix))
    } else {
        None
    }
}

fn is_quote_opening_context(bytes: &[u8], i: usize) -> bool {
    i == 0
        || bytes[i - 1].is_ascii_whitespace()
        || matches!(bytes[i - 1], b'[' | b',' | b':' | b'{')
}

fn strip_yaml_comment(s: &str) -> &str {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match b {
                b'\'' if is_quote_opening_context(bytes, i) => in_single = true,
                b'"' if is_quote_opening_context(bytes, i) => in_double = true,
                b'#' if i == 0 || bytes[i - 1].is_ascii_whitespace() => {
                    return &s[..i];
                }
                _ => {}
            }
        }
        i += 1;
    }
    s
}

/// Error for YAML nested deeper than [`MAX_YAML_DEPTH`]; the parser recurses once per level.
fn yaml_too_deep(line_no: usize) -> KsyError {
    KsyError::YamlParse(format!(
        "line {line_no}: YAML nesting is deeper than {MAX_YAML_DEPTH} levels"
    ))
}

/// `depth` is the nesting level of the value being parsed (0 for the document root).
fn parse_yaml_block(
    lines: &[YamlLine],
    idx: usize,
    expected_indent: usize,
    depth: usize,
) -> Result<(YamlValue, usize), KsyError> {
    if idx >= lines.len() {
        return Ok((YamlValue::Null, idx));
    }
    if depth > MAX_YAML_DEPTH {
        return Err(yaml_too_deep(lines[idx].line_no));
    }
    if lines[idx].text == "-" || lines[idx].text.starts_with("- ") {
        parse_yaml_seq(lines, idx, expected_indent, depth)
    } else {
        parse_yaml_map(lines, idx, expected_indent, depth)
    }
}

fn parse_yaml_seq(
    lines: &[YamlLine],
    mut idx: usize,
    seq_indent: usize,
    depth: usize,
) -> Result<(YamlValue, usize), KsyError> {
    let mut items = Vec::new();
    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent < seq_indent {
            break;
        }
        if line.indent != seq_indent || !(line.text == "-" || line.text.starts_with("- ")) {
            break;
        }
        let rest = if line.text == "-" {
            ""
        } else {
            line.text[2..].trim_start()
        };
        if rest.is_empty() {
            idx += 1;
            if idx < lines.len() && lines[idx].indent > seq_indent {
                let (val, next_i) = parse_yaml_block(lines, idx, lines[idx].indent, depth + 1)?;
                items.push(val);
                idx = next_i;
            } else {
                items.push(YamlValue::Null);
            }
        } else if let Some((k, v_str)) = split_yaml_key_val(rest) {
            let item_indent = seq_indent + 2;
            let mut entries = Vec::new();
            let first_val = if v_str.is_empty() {
                idx += 1;
                if idx < lines.len()
                    && (lines[idx].indent > item_indent
                        || (lines[idx].indent == item_indent
                            && (lines[idx].text == "-" || lines[idx].text.starts_with("- "))))
                {
                    let (nested, next_i) =
                        parse_yaml_block(lines, idx, lines[idx].indent, depth + 2)?;
                    idx = next_i;
                    nested
                } else {
                    YamlValue::Null
                }
            } else {
                let scalar = parse_inline_yaml_value(v_str, line.line_no, depth + 2)?;
                idx += 1;
                scalar
            };
            entries.push((unquote_yaml_key(k), first_val));

            if idx < lines.len()
                && lines[idx].indent > seq_indent
                && !(lines[idx].text == "-" || lines[idx].text.starts_with("- "))
            {
                let sibling_indent = lines[idx].indent;
                let (more, next_i) = parse_yaml_map(lines, idx, sibling_indent, depth + 1)?;
                if let YamlValue::Map(more_entries) = more {
                    entries.extend(more_entries);
                }
                idx = next_i;
            }
            items.push(YamlValue::Map(entries));
        } else {
            items.push(parse_inline_yaml_value(rest, line.line_no, depth + 1)?);
            idx += 1;
        }
    }
    Ok((YamlValue::Seq(items), idx))
}

fn parse_yaml_map(
    lines: &[YamlLine],
    mut idx: usize,
    map_indent: usize,
    depth: usize,
) -> Result<(YamlValue, usize), KsyError> {
    let mut entries = Vec::new();
    while idx < lines.len() {
        let line = &lines[idx];
        if line.indent < map_indent {
            break;
        }
        if line.indent > map_indent {
            return Err(KsyError::YamlParse(format!(
                "line {}: unexpected indentation",
                line.line_no
            )));
        }
        if line.text == "-" || line.text.starts_with("- ") {
            break;
        }
        let Some((k, v_str)) = split_yaml_key_val(&line.text) else {
            return Err(KsyError::YamlParse(format!(
                "line {}: expected 'key: value' mapping entry, found '{}'",
                line.line_no,
                truncate_chars(&line.text, MAX_ERROR_QUOTE_CHARS)
            )));
        };
        let key = unquote_yaml_key(k);
        if v_str.is_empty() {
            idx += 1;
            if idx < lines.len()
                && (lines[idx].indent > map_indent
                    || (lines[idx].indent == map_indent
                        && (lines[idx].text == "-" || lines[idx].text.starts_with("- "))))
            {
                let (val, next_i) = parse_yaml_block(lines, idx, lines[idx].indent, depth + 1)?;
                entries.push((key, val));
                idx = next_i;
            } else {
                entries.push((key, YamlValue::Null));
            }
        } else {
            let val = parse_inline_yaml_value(v_str, line.line_no, depth + 1)?;
            entries.push((key, val));
            idx += 1;
        }
    }
    Ok((YamlValue::Map(entries), idx))
}

fn split_yaml_key_val(s: &str) -> Option<(&str, &str)> {
    let bytes = s.as_bytes();
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;
    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match b {
                b'\'' if is_quote_opening_context(bytes, i) => in_single = true,
                b'"' if is_quote_opening_context(bytes, i) => in_double = true,
                b'[' | b'{' => return None,
                b':' if i + 1 == bytes.len() || bytes[i + 1].is_ascii_whitespace() => {
                    let key = s[..i].trim();
                    let val = s[i + 1..].trim();
                    return Some((key, val));
                }
                _ => {}
            }
        }
        i += 1;
    }
    None
}

fn unquote_yaml_key(k: &str) -> String {
    let t = k.trim();
    if let Some(inner) = t.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        unescape_double_quoted(inner)
            .map(|(text, _)| text)
            .unwrap_or_else(|_| inner.to_owned())
    } else if let Some(inner) = t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')) {
        inner.replace("''", "'")
    } else {
        t.to_owned()
    }
}

/// `depth` is the nesting level of the value (see [`parse_yaml_block`]).
fn parse_inline_yaml_value(raw: &str, line_no: usize, depth: usize) -> Result<YamlValue, KsyError> {
    if depth > MAX_YAML_DEPTH {
        return Err(yaml_too_deep(line_no));
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() || matches!(trimmed, "null" | "~") {
        return Ok(YamlValue::Null);
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let items = split_flow_items(&trimmed[1..trimmed.len() - 1], line_no)?;
        let parsed = items
            .into_iter()
            .map(|item| parse_inline_yaml_value(item, line_no, depth + 1))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(YamlValue::Seq(parsed));
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        let items = split_flow_items(&trimmed[1..trimmed.len() - 1], line_no)?;
        let mut entries = Vec::new();
        for item in items {
            let (k, v) = split_yaml_key_val(item).ok_or_else(|| {
                KsyError::YamlParse(format!(
                    "line {line_no}: invalid flow mapping entry '{}'",
                    truncate_chars(item, MAX_ERROR_QUOTE_CHARS)
                ))
            })?;
            entries.push((
                unquote_yaml_key(k),
                parse_inline_yaml_value(v, line_no, depth + 1)?,
            ));
        }
        return Ok(YamlValue::Map(entries));
    }
    if let Some(inner) = trimmed.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
        let (text, raw_bytes) = unescape_double_quoted(inner)?;
        if text.as_bytes() != raw_bytes.as_slice() {
            return Ok(YamlValue::ByteStr {
                text,
                raw: raw_bytes,
            });
        }
        return Ok(YamlValue::Str(text));
    }
    if let Some(inner) = trimmed
        .strip_prefix('\'')
        .and_then(|s| s.strip_suffix('\''))
    {
        return Ok(YamlValue::Str(inner.replace("''", "'")));
    }
    if trimmed.eq_ignore_ascii_case("true") {
        return Ok(YamlValue::Bool(true));
    }
    if trimmed.eq_ignore_ascii_case("false") {
        return Ok(YamlValue::Bool(false));
    }
    if let Some(n) = parse_yaml_int(trimmed) {
        return Ok(YamlValue::Int(n));
    }
    Ok(YamlValue::Str(trimmed.to_owned()))
}

/// Splits the inside of a flow collection at its top-level commas, borrowing from `inner` (copying
/// would make deep nesting quadratic in memory).
fn split_flow_items(inner: &str, line_no: usize) -> Result<Vec<&str>, KsyError> {
    let bytes = inner.as_bytes();
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut depth_brack = 0usize;
    let mut depth_brace = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    let mut i = 0usize;

    while i < bytes.len() {
        let b = bytes[i];
        if in_double {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_double = false;
            }
        } else if in_single {
            if b == b'\'' {
                if bytes.get(i + 1) == Some(&b'\'') {
                    i += 1;
                } else {
                    in_single = false;
                }
            }
        } else {
            match b {
                b'\'' if is_quote_opening_context(bytes, i) => in_single = true,
                b'"' if is_quote_opening_context(bytes, i) => in_double = true,
                b'[' => depth_brack += 1,
                b']' => depth_brack = depth_brack.saturating_sub(1),
                b'{' => depth_brace += 1,
                b'}' => depth_brace = depth_brace.saturating_sub(1),
                b',' if depth_brack == 0 && depth_brace == 0 => {
                    let slice = inner[start..i].trim();
                    if !slice.is_empty() {
                        items.push(slice);
                    }
                    start = i + 1;
                }
                _ => {}
            }
        }
        i += 1;
    }

    if in_single || in_double {
        return Err(KsyError::YamlParse(format!(
            "line {line_no}: unterminated quoted string inside flow collection"
        )));
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(tail);
    }
    Ok(items)
}

fn unescape_double_quoted(s: &str) -> Result<(String, Vec<u8>), KsyError> {
    let bytes = s.as_bytes();
    let mut out_str = String::with_capacity(s.len());
    let mut out_raw = Vec::with_capacity(s.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i += 1;
            let Some(&esc) = bytes.get(i) else {
                return Err(KsyError::YamlParse(
                    "trailing '\\' in double-quoted string".to_owned(),
                ));
            };
            match esc {
                b'x' => {
                    if i + 2 >= bytes.len()
                        || !bytes[i + 1].is_ascii_hexdigit()
                        || !bytes[i + 2].is_ascii_hexdigit()
                    {
                        return Err(KsyError::YamlParse(
                            "invalid or incomplete \\xHH escape in YAML string".to_owned(),
                        ));
                    }
                    let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3]).expect("ASCII hex");
                    let b = u8::from_str_radix(hex_str, 16).expect("ASCII hex");
                    out_raw.push(b);
                    if b < 0x80 {
                        out_str.push(b as char);
                    } else {
                        out_str.push('\u{FFFD}');
                    }
                    i += 2;
                }
                b'u' | b'U' => {
                    let width = if esc == b'u' { 4 } else { 8 };
                    let ch = bytes
                        .get(i + 1..i + 1 + width)
                        .filter(|hex| hex.iter().all(u8::is_ascii_hexdigit))
                        .and_then(|hex| std::str::from_utf8(hex).ok())
                        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                        .and_then(char::from_u32)
                        .ok_or_else(|| {
                            KsyError::YamlParse(format!(
                                "invalid \\{} escape in YAML string (expected {width} hex digits \
                                 naming a Unicode scalar value)",
                                esc as char
                            ))
                        })?;
                    push_utf8(&mut out_str, &mut out_raw, ch);
                    i += width;
                }
                _ => {
                    // The preceding `\` is ASCII, so `i` is on a char boundary: decode the
                    // escaped character as a full UTF-8 scalar so a multi-byte one is never split.
                    let escaped = s[i..].chars().next().ok_or_else(|| {
                        KsyError::YamlParse("invalid escape in double-quoted string".to_owned())
                    })?;
                    let ch = match escaped {
                        '0' => '\0',
                        'a' => '\u{07}',
                        'b' => '\u{08}',
                        't' => '\t',
                        'n' => '\n',
                        'v' => '\u{0B}',
                        'f' => '\u{0C}',
                        'r' => '\r',
                        'e' => '\u{1B}',
                        'N' => '\u{85}',
                        '_' => '\u{A0}',
                        'L' => '\u{2028}',
                        'P' => '\u{2029}',
                        // `\\`, `\"`, `\/`, `\ ` and `\<TAB>` stand for the character itself;
                        // unknown escapes are leniently kept verbatim the same way.
                        other => other,
                    };
                    push_utf8(&mut out_str, &mut out_raw, ch);
                    // The shared `i += 1` below steps past the escape's final byte.
                    i += escaped.len_utf8() - 1;
                }
            }
            i += 1;
        } else {
            let ch = s[i..]
                .chars()
                .next()
                .ok_or_else(|| KsyError::YamlParse("invalid UTF-8 escape boundary".to_owned()))?;
            push_utf8(&mut out_str, &mut out_raw, ch);
            i += ch.len_utf8();
        }
    }
    Ok((out_str, out_raw))
}

/// Appends `ch` to the decoded text and its UTF-8 encoding to the raw bytes.
fn push_utf8(out_str: &mut String, out_raw: &mut Vec<u8>, ch: char) {
    let mut enc = [0u8; 4];
    out_str.push(ch);
    out_raw.extend_from_slice(ch.encode_utf8(&mut enc).as_bytes());
}

fn parse_yaml_int(s: &str) -> Option<i128> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (neg, body) = if let Some(rest) = trimmed.strip_prefix('-') {
        (true, rest)
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        (false, rest)
    } else {
        (false, trimmed)
    };
    let clean = body.replace('_', "");
    if clean.is_empty() {
        return None;
    }
    let parsed = if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        if hex.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        i128::from_str_radix(hex, 16).ok()?
    } else if let Some(oct) = clean
        .strip_prefix("0o")
        .or_else(|| clean.strip_prefix("0O"))
    {
        if oct.is_empty() || !oct.bytes().all(|b| matches!(b, b'0'..=b'7')) {
            return None;
        }
        i128::from_str_radix(oct, 8).ok()?
    } else if let Some(bin) = clean
        .strip_prefix("0b")
        .or_else(|| clean.strip_prefix("0B"))
    {
        if bin.is_empty() || !bin.bytes().all(|b| b == b'0' || b == b'1') {
            return None;
        }
        i128::from_str_radix(bin, 2).ok()?
    } else {
        if !clean.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        clean.parse::<i128>().ok()?
    };
    Some(if neg { -parsed } else { parsed })
}

fn map_get<'a>(entries: &'a [(String, YamlValue)], key: &str) -> Option<&'a YamlValue> {
    entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
}

fn map_get_str<'a>(val: &'a YamlValue, key: &str) -> Option<&'a str> {
    let YamlValue::Map(entries) = val else {
        return None;
    };
    match map_get(entries, key) {
        Some(YamlValue::Str(s)) => Some(s.as_str()),
        Some(YamlValue::ByteStr { text, .. }) => Some(text.as_str()),
        _ => None,
    }
}

#[derive(Debug, Clone)]
struct KsyEnum {
    /// Shared with every field that uses the enum instead of copied into each one.
    variants: Rc<BTreeMap<i128, String>>,
}

#[derive(Debug, Clone)]
struct KsyType {
    endian: Option<&'static str>,
    seq: Vec<YamlValue>,
    /// [`yaml_weight`] of `seq`, charged to the expansion budget each time the type is expanded.
    seq_weight: usize,
    enums: HashMap<String, KsyEnum>,
    types: HashMap<String, KsyType>,
}

/// Approximate size of a parsed YAML value; converting a `seq` costs time in proportion to it.
fn yaml_weight(val: &YamlValue) -> usize {
    match val {
        YamlValue::Null | YamlValue::Bool(_) | YamlValue::Int(_) => 1,
        YamlValue::Str(s) => 1 + s.len(),
        YamlValue::ByteStr { text, raw } => 1 + text.len() + raw.len(),
        YamlValue::Seq(items) => items.iter().map(yaml_weight).fold(1, usize::saturating_add),
        YamlValue::Map(entries) => entries
            .iter()
            .map(|(k, v)| yaml_weight(v).saturating_add(1 + k.len()))
            .fold(1, usize::saturating_add),
    }
}

/// Parses `enums`, shortening labels over the schema's [`MAX_LABEL_BYTES`] limit and counting
/// them in `shortened`.
fn parse_enums(val: Option<&YamlValue>, shortened: &mut usize) -> HashMap<String, KsyEnum> {
    let mut out = HashMap::new();
    let Some(YamlValue::Map(entries)) = val else {
        return out;
    };
    for (enum_name, enum_val) in entries {
        let Some(YamlValue::Map(pairs)) = Some(enum_val).filter(|v| matches!(v, YamlValue::Map(_)))
        else {
            continue;
        };
        let mut variants = BTreeMap::new();
        for (raw_k, raw_v) in pairs {
            if let Some(k_num) = parse_yaml_int(raw_k) {
                let mut label = match raw_v {
                    YamlValue::Str(s) => s.clone(),
                    YamlValue::ByteStr { text, .. } => text.clone(),
                    YamlValue::Map(m) => map_get_str(raw_v, "id")
                        .map(str::to_owned)
                        .or_else(|| m.first().and_then(|(_, v)| v.as_scalar_string()))
                        .unwrap_or_else(|| raw_k.clone()),
                    _ => raw_v.as_scalar_string().unwrap_or_else(|| raw_k.clone()),
                };
                if label.len() > MAX_LABEL_BYTES {
                    let mut end = MAX_LABEL_BYTES;
                    while !label.is_char_boundary(end) {
                        end -= 1;
                    }
                    label.truncate(end);
                    *shortened += 1;
                }
                variants.insert(k_num, label);
            }
        }
        if !variants.is_empty() {
            out.insert(
                enum_name.clone(),
                KsyEnum {
                    variants: Rc::new(variants),
                },
            );
        }
    }
    out
}

fn parse_types(val: Option<&YamlValue>, labels_shortened: &mut usize) -> HashMap<String, KsyType> {
    let mut out = HashMap::new();
    let Some(YamlValue::Map(entries)) = val else {
        return out;
    };
    for (type_name, type_val) in entries {
        let YamlValue::Map(type_entries) = type_val else {
            continue;
        };
        let sub_meta = map_get(type_entries, "meta");
        let endian = match sub_meta
            .and_then(|m| map_get_str(m, "endian"))
            .or_else(|| map_get_str(type_val, "endian"))
        {
            Some("le") => Some("little"),
            Some("be") => Some("big"),
            _ => None,
        };
        let seq = match map_get(type_entries, "seq") {
            Some(YamlValue::Seq(items)) => items.clone(),
            _ => Vec::new(),
        };
        let seq_weight = seq.iter().map(yaml_weight).fold(0, usize::saturating_add);
        let enums = parse_enums(map_get(type_entries, "enums"), labels_shortened);
        let types = parse_types(map_get(type_entries, "types"), labels_shortened);
        out.insert(
            type_name.clone(),
            KsyType {
                endian,
                seq,
                seq_weight,
                enums,
                types,
            },
        );
    }
    out
}

#[derive(Debug, Clone)]
struct TomlBitField {
    name: String,
    offset: u8,
    width: u8,
    enum_values: Rc<BTreeMap<i128, String>>,
}

#[derive(Debug, Clone)]
struct TomlField {
    name: String,
    kind: String,
    endian: Option<&'static str>,
    color: Option<&'static str>,
    len: Option<u64>,
    len_from: Option<String>,
    len_to_eof: bool,
    enum_values: Rc<BTreeMap<i128, String>>,
    fields: Vec<TomlField>,
    count: Option<u64>,
    count_from: Option<String>,
    item_fields: Vec<TomlField>,
    bits: Vec<TomlBitField>,
}

impl TomlField {
    fn new(name: impl Into<String>, kind: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            kind: kind.into(),
            endian: None,
            color: None,
            len: None,
            len_from: None,
            len_to_eof: false,
            enum_values: Rc::default(),
            fields: Vec::new(),
            count: None,
            count_from: None,
            item_fields: Vec::new(),
            bits: Vec::new(),
        }
    }

    fn fixed_byte_len(&self) -> Option<u64> {
        match self.kind.as_str() {
            "u8" | "i8" => Some(1),
            "u16" | "i16" => Some(2),
            "u32" | "i32" | "f32" => Some(4),
            "u64" | "i64" | "f64" => Some(8),
            "bytes" | "ascii" | "utf8" => self.len,
            "struct" => {
                let mut sum = 0u64;
                for c in &self.fields {
                    sum = sum.checked_add(c.fixed_byte_len()?)?;
                }
                Some(sum)
            }
            "array" => {
                let count = self.count?;
                let mut item_sum = 0u64;
                for c in &self.item_fields {
                    item_sum = item_sum.checked_add(c.fixed_byte_len()?)?;
                }
                count.checked_mul(item_sum)
            }
            _ => None,
        }
    }
}

struct ConvertCtx<'a> {
    default_endian: &'static str,
    bit_endian_le: bool,
    root_enums: &'a HashMap<String, KsyEnum>,
    root_types: &'a HashMap<String, KsyType>,
    warnings: &'a mut Vec<String>,
    magics: &'a mut Vec<(u64, Vec<u8>)>,
    limits: KsyLimits,
    fields_emitted: usize,
    enum_entries_emitted: usize,
    /// Fields whose enum labels were dropped by the enum-entry budget.
    enums_omitted: usize,
    /// The first [`MAX_NAMED_ENUM_OMISSIONS`] different names and enums among them, each with the
    /// number of those fields that have it.
    named_enum_omissions: Vec<EnumOmission>,
    /// Lower bound on the size of the TOML rendered so far.
    output_bytes: usize,
    expansion_work: usize,
}

impl ConvertCtx<'_> {
    /// Records a conversion note. Notes are rendered into the TOML as comments, so they count
    /// toward the output budget.
    fn warn(&mut self, note: String) -> Result<(), KsyError> {
        let note = escape_note(note);
        self.charge_output(note.len())?;
        self.warnings.push(note);
        Ok(())
    }

    fn charge_output(&mut self, bytes: usize) -> Result<(), KsyError> {
        self.output_bytes = self.output_bytes.saturating_add(bytes);
        if self.output_bytes > self.limits.max_output_bytes {
            return Err(output_too_large(self.limits.max_output_bytes));
        }
        Ok(())
    }

    /// Counts one emitted field (or bitfield member) named `name` against the budget.
    fn charge_field(&mut self, name: &str) -> Result<(), KsyError> {
        self.fields_emitted += 1;
        if self.fields_emitted > self.limits.max_fields {
            return Err(KsyError::TooLarge(format!(
                "the converted schema would exceed {} fields (user types are expanded inline \
                 at every use)",
                self.limits.max_fields
            )));
        }
        self.charge_output(MIN_RENDERED_FIELD_BYTES.saturating_add(name.len()))
    }

    /// Counts re-reading a user type's `seq` (of [`yaml_weight`] `weight`) for one more expansion.
    fn charge_expansion(&mut self, weight: usize) -> Result<(), KsyError> {
        self.expansion_work = self.expansion_work.saturating_add(weight);
        if self.expansion_work > self.limits.max_expansion_work {
            return Err(KsyError::TooLarge(format!(
                "expanding user types would re-read more than {} bytes of YAML",
                self.limits.max_expansion_work
            )));
        }
        Ok(())
    }

    /// Returns the enum labels `field` may render: all of `field_enum`'s labels, or none if they
    /// would take the total over the enum-entry budget. Labels that fit are kept, so a later
    /// field with a smaller enum can still get its labels.
    fn attach_enum(
        &mut self,
        field: &str,
        field_enum: FieldEnum,
    ) -> Result<Rc<BTreeMap<i128, String>>, KsyError> {
        let labels = field_enum.labels;
        if labels.is_empty() {
            return Ok(labels);
        }
        let entries = self.enum_entries_emitted.saturating_add(labels.len());
        if entries > self.limits.max_enum_entries {
            self.enums_omitted += 1;
            // Every use of a user type repeats its fields, so the same name and enum come again.
            if let Some(same) = self
                .named_enum_omissions
                .iter_mut()
                .find(|o| o.field == field && o.enum_name == field_enum.name)
            {
                same.count += 1;
            } else if self.named_enum_omissions.len() < MAX_NAMED_ENUM_OMISSIONS {
                let omission = EnumOmission {
                    field: field.to_owned(),
                    enum_name: field_enum.name,
                    count: 1,
                };
                // Quoted in a note, which is rendered as a comment.
                self.charge_output(escape_note(omission.describe()).len() + 2)?;
                self.named_enum_omissions.push(omission);
            }
            return Ok(Rc::default());
        }
        self.enum_entries_emitted = entries;
        // Each entry renders as `"<key>" = "<label>", `, at least 8 bytes besides the label.
        self.charge_output(
            labels
                .values()
                .map(|label| label.len().saturating_add(8))
                .fold(0, usize::saturating_add),
        )?;
        Ok(labels)
    }
}

/// Fields of one name and enum that the enum-entry budget left without labels.
struct EnumOmission {
    field: String,
    enum_name: String,
    /// How many fields of the converted schema these are.
    count: usize,
}

impl EnumOmission {
    /// `field 'x' (enum 'y')`, followed by ` x2` and so on for more than one field.
    fn describe(&self) -> String {
        let named = format!("field '{}' (enum '{}')", self.field, self.enum_name);
        if self.count > 1 {
            format!("{named} x{}", self.count)
        } else {
            named
        }
    }
}

fn output_too_large(max_bytes: usize) -> KsyError {
    KsyError::TooLarge(format!(
        "the converted schema would exceed {max_bytes} bytes of TOML"
    ))
}

struct BitRunItem {
    name: String,
    width: u8,
    field_enum: FieldEnum,
}

fn convert_seq_items(
    ctx: &mut ConvertCtx<'_>,
    items: &[YamlValue],
    allow_magics: bool,
    depth: usize,
    scope_enums: &HashMap<String, KsyEnum>,
    scope_types: &HashMap<String, KsyType>,
    active_types: &mut Vec<String>,
) -> Result<Vec<TomlField>, KsyError> {
    let mut out = Vec::new();
    let mut static_offset: Option<u64> = if allow_magics { Some(0) } else { None };
    let mut idx = 0usize;

    while idx < items.len() {
        let Some(YamlValue::Map(entries)) = items.get(idx) else {
            idx += 1;
            continue;
        };

        let raw_id = map_get(entries, "id")
            .and_then(YamlValue::as_scalar_string)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("field_{}", out.len()));

        if map_get(entries, "if").is_some() {
            ctx.warn(format!(
                "field '{raw_id}': conditional `if` predicate ignored (rendered unconditionally)"
            ))?;
        }
        if map_get(entries, "process").is_some() {
            ctx.warn(format!(
                "field '{raw_id}': `process` transform is unsupported in declarative schemas"
            ))?;
        }

        // Group consecutive pure bitfield scalars (`b1`..`b64`) into u8/u16/u32/u64 with `bits`.
        if let Some((_first_w, first_be)) = parse_bit_type(entries)
            && map_get(entries, "repeat").is_none()
        {
            let run_le = first_be.unwrap_or(ctx.bit_endian_le);
            let mut bit_run = Vec::new();
            let mut total_bits = 0usize;
            while idx < items.len() {
                let Some(YamlValue::Map(next_entries)) = items.get(idx) else {
                    break;
                };
                if map_get(next_entries, "repeat").is_some() {
                    break;
                }
                let Some((w, explicit_le)) = parse_bit_type(next_entries) else {
                    break;
                };
                if !bit_run.is_empty() && explicit_le.is_some_and(|le| le != run_le) {
                    break;
                }
                if total_bits + usize::from(w) > 64 && matches!(total_bits, 8 | 16 | 32) {
                    break;
                }
                let b_name = map_get(next_entries, "id")
                    .and_then(YamlValue::as_scalar_string)
                    .map(|s| s.trim().to_owned())
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| format!("bit_{}", bit_run.len()));
                let field_enum = resolve_field_enum(ctx, scope_enums, next_entries);
                bit_run.push(BitRunItem {
                    name: b_name,
                    width: w,
                    field_enum,
                });
                total_bits += usize::from(w);
                idx += 1;
                if matches!(total_bits, 8 | 16 | 32 | 64) {
                    break;
                }
            }

            if let Some(container_kind) = match total_bits {
                8 => Some("u8"),
                16 => Some("u16"),
                32 => Some("u32"),
                64 => Some("u64"),
                _ => None,
            } {
                let mut field = TomlField::new(
                    bit_run
                        .first()
                        .map(|b| format!("{}_bits", b.name))
                        .unwrap_or_else(|| "flags".to_owned()),
                    container_kind,
                );
                ctx.charge_field(&field.name)?;
                if total_bits > 8 {
                    field.endian = Some(if run_le { "little" } else { "big" });
                }
                field.color = Some("metadata");
                let mut cursor_le = 0u8;
                let mut cursor_be = total_bits as u8;
                for item in bit_run {
                    ctx.charge_field(&item.name)?;
                    let enum_values = ctx.attach_enum(&item.name, item.field_enum)?;
                    let offset = if run_le {
                        let o = cursor_le;
                        cursor_le += item.width;
                        o
                    } else {
                        cursor_be -= item.width;
                        cursor_be
                    };
                    field.bits.push(TomlBitField {
                        name: item.name,
                        offset,
                        width: item.width,
                        enum_values,
                    });
                }
                static_offset =
                    static_offset.and_then(|off| off.checked_add((total_bits / 8) as u64));
                out.push(field);
                continue;
            } else {
                let byte_len = total_bits.div_ceil(8) as u64;
                ctx.warn(format!(
                    "bitfield group near '{raw_id}' totaled {total_bits} bits (not 8/16/32/64); mapped as {byte_len}-byte opaque block"
                ))?;
                let mut field = TomlField::new(format!("{raw_id}_bits"), "bytes");
                ctx.charge_field(&field.name)?;
                field.len = Some(byte_len.max(1));
                static_offset = static_offset.and_then(|off| off.checked_add(byte_len));
                out.push(field);
                continue;
            }
        }

        idx += 1;

        let has_repeat = map_get(entries, "repeat").is_some();
        let child_depth = depth + usize::from(has_repeat);
        if let Some(mut field) = convert_single_item(
            ctx,
            &raw_id,
            entries,
            static_offset,
            child_depth,
            scope_enums,
            scope_types,
            active_types,
        )? {
            ctx.charge_field(&field.name)?;
            if let Some(repeat_mode) =
                map_get(entries, "repeat").and_then(YamlValue::as_scalar_string)
            {
                field = wrap_repeat_field(ctx, &raw_id, entries, &repeat_mode, field)?;
                ctx.charge_field(&field.name)?;
            }
            if let Some(len) = field.fixed_byte_len() {
                static_offset = static_offset.and_then(|off| off.checked_add(len));
            } else {
                static_offset = None;
            }
            out.push(field);
        } else {
            static_offset = None;
        }
    }

    Ok(out)
}

fn parse_bit_type(entries: &[(String, YamlValue)]) -> Option<(u8, Option<bool>)> {
    let raw_ty = map_get(entries, "type")?.as_scalar_string()?;
    let trimmed = raw_ty.trim();
    let rest = trimmed.strip_prefix('b')?;
    let (digits, endian_le) = if let Some(d) = rest.strip_suffix("be") {
        (d, Some(false))
    } else if let Some(d) = rest.strip_suffix("le") {
        (d, Some(true))
    } else {
        (rest, None)
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let width = digits.parse::<u8>().ok()?;
    (1..=64).contains(&width).then_some((width, endian_le))
}

#[allow(clippy::too_many_arguments)]
fn convert_single_item(
    ctx: &mut ConvertCtx<'_>,
    raw_id: &str,
    entries: &[(String, YamlValue)],
    static_offset: Option<u64>,
    depth: usize,
    scope_enums: &HashMap<String, KsyEnum>,
    scope_types: &HashMap<String, KsyType>,
    active_types: &mut Vec<String>,
) -> Result<Option<TomlField>, KsyError> {
    // Magic/constant byte assertion: `contents: "MAGIC"` or `[0x89, 0x50, ...]`.
    if let Some(contents) = map_get(entries, "contents")
        && let Some((bytes, is_printable_ascii)) = parse_contents_bytes(contents)
    {
        if bytes.is_empty() {
            ctx.warn(format!(
                "field '{raw_id}': skipped empty `contents` assertion"
            ))?;
            return Ok(None);
        }
        if let Some(offset) = static_offset
            && bytes.len() <= 256
        {
            ctx.magics.push((offset, bytes.clone()));
        }
        let mut f = TomlField::new(raw_id, if is_printable_ascii { "ascii" } else { "bytes" });
        f.len = Some(bytes.len() as u64);
        f.color = Some("signature");
        return Ok(Some(f));
    }

    let size_eos = map_get(entries, "size-eos")
        .and_then(YamlValue::as_bool)
        .unwrap_or(false);
    let size_val = map_get(entries, "size");

    let type_val = map_get(entries, "type");
    if let Some(YamlValue::Map(sw_map)) = type_val
        && map_get(sw_map, "switch-on").is_some()
    {
        ctx.warn(format!(
            "field '{raw_id}': dynamic `switch-on` mapped to bounded bytes/tail placeholder"
        ))?;
        let mut f = TomlField::new(raw_id, "bytes");
        apply_size_spec(&mut f, size_val, size_eos, true, ctx, raw_id)?;
        return Ok(Some(f));
    }

    let type_str = type_val.and_then(YamlValue::as_scalar_string);
    let field_enum = resolve_field_enum(ctx, scope_enums, entries);

    match type_str.as_deref().map(str::trim) {
        None | Some("") => {
            let mut f = TomlField::new(raw_id, "bytes");
            apply_size_spec(&mut f, size_val, size_eos, true, ctx, raw_id)?;
            Ok(Some(f))
        }
        Some(ty) if map_scalar_type(ty).is_some() => {
            let (kind, endian_override) = map_scalar_type(ty).expect("mapped scalar");
            let mut f = TomlField::new(raw_id, kind);
            f.endian = endian_override;
            f.enum_values = ctx.attach_enum(raw_id, field_enum)?;
            Ok(Some(f))
        }
        Some("str") => {
            let enc = map_get(entries, "encoding")
                .and_then(YamlValue::as_scalar_string)
                .unwrap_or_default()
                .to_ascii_lowercase();
            let kind = if enc.contains("ascii") {
                "ascii"
            } else {
                "utf8"
            };
            let mut f = TomlField::new(raw_id, kind);
            apply_size_spec(&mut f, size_val, size_eos, true, ctx, raw_id)?;
            Ok(Some(f))
        }
        Some("strz") => {
            let mut f = TomlField::new(raw_id, "cstring");
            f.color = Some("metadata");
            Ok(Some(f))
        }
        Some(custom) => {
            let base_name = custom.split('(').next().unwrap_or(custom).trim();
            if custom.contains('(') {
                ctx.warn(format!(
                    "field '{raw_id}': ignored type arguments in '{custom}'"
                ))?;
            }
            // Borrow the type: it is expanded again at every use, so copying it each time costs.
            let root_types = ctx.root_types;
            if let Some(sub) = scope_types
                .get(base_name)
                .or_else(|| root_types.get(base_name))
            {
                if size_val.is_some() || size_eos {
                    ctx.warn(format!(
                        "field '{raw_id}': isolated substream `size`/`size-eos` on custom type '{base_name}' is parsed in main stream"
                    ))?;
                }
                if depth + 1 >= MAX_KSY_DEPTH || active_types.iter().any(|t| t == base_name) {
                    ctx.warn(format!(
                        "field '{raw_id}': recursion or nesting limit reached for type '{base_name}'"
                    ))?;
                    let mut f = TomlField::new(raw_id, "bytes");
                    apply_size_spec(&mut f, size_val, size_eos, true, ctx, raw_id)?;
                    return Ok(Some(f));
                }
                ctx.charge_expansion(sub.seq_weight)?;
                active_types.push(base_name.to_owned());
                let prev_endian = ctx.default_endian;
                if let Some(sub_endian) = sub.endian {
                    ctx.default_endian = sub_endian;
                }
                let child_fields = convert_seq_items(
                    ctx,
                    &sub.seq,
                    false,
                    depth + 1,
                    &sub.enums,
                    &sub.types,
                    active_types,
                )?;
                ctx.default_endian = prev_endian;
                active_types.pop();

                let mut f = TomlField::new(raw_id, "struct");
                f.endian = sub.endian;
                f.fields = child_fields;
                Ok(Some(f))
            } else {
                ctx.warn(format!(
                    "field '{raw_id}': unknown external/dynamic type '{base_name}' mapped as raw bytes"
                ))?;
                let mut f = TomlField::new(raw_id, "bytes");
                apply_size_spec(&mut f, size_val, size_eos, true, ctx, raw_id)?;
                Ok(Some(f))
            }
        }
    }
}

fn wrap_repeat_field(
    ctx: &mut ConvertCtx<'_>,
    raw_id: &str,
    entries: &[(String, YamlValue)],
    repeat_mode: &str,
    inner: TomlField,
) -> Result<TomlField, KsyError> {
    match repeat_mode.trim() {
        "expr" => {
            if let Some(expr_val) = map_get(entries, "repeat-expr") {
                if let Some(n) = expr_val.as_int().and_then(|v| u64::try_from(v).ok()) {
                    let mut arr = TomlField::new(raw_id, "array");
                    arr.count = Some(n);
                    arr.item_fields = vec![inner];
                    return Ok(arr);
                }
                if let Some(ident) = expr_val.as_scalar_string()
                    && is_simple_ident(ident.trim())
                {
                    ctx.charge_output(ident.trim().len())?;
                    let mut arr = TomlField::new(raw_id, "array");
                    arr.count_from = Some(ident.trim().to_owned());
                    arr.item_fields = vec![inner];
                    return Ok(arr);
                }
            }
            ctx.warn(format!(
                "field '{raw_id}': unsupported `repeat-expr` expression; capped to 1 item"
            ))?;
            let mut arr = TomlField::new(raw_id, "array");
            arr.count = Some(1);
            arr.item_fields = vec![inner];
            Ok(arr)
        }
        other => {
            ctx.warn(format!(
                "field '{raw_id}': `repeat: {other}` is dynamic; capped to 1 preview item"
            ))?;
            let mut arr = TomlField::new(raw_id, "array");
            arr.count = Some(1);
            arr.item_fields = vec![inner];
            Ok(arr)
        }
    }
}

fn apply_size_spec(
    field: &mut TomlField,
    size_val: Option<&YamlValue>,
    size_eos: bool,
    fallback_eof: bool,
    ctx: &mut ConvertCtx<'_>,
    raw_id: &str,
) -> Result<(), KsyError> {
    if size_eos {
        field.len_to_eof = true;
        return Ok(());
    }
    match size_val {
        Some(v) => {
            if let Some(n) = v.as_int().and_then(|n| u64::try_from(n).ok()) {
                field.len = Some(n);
            } else if let Some(expr) = v.as_scalar_string() {
                let trimmed = expr.trim();
                if is_simple_ident(trimmed) {
                    ctx.charge_output(trimmed.len())?;
                    field.len_from = Some(trimmed.to_owned());
                } else {
                    ctx.warn(format!(
                        "field '{raw_id}': complex size expression '{trimmed}' mapped as len_to_eof"
                    ))?;
                    field.len_to_eof = true;
                }
            } else if fallback_eof {
                field.len_to_eof = true;
            }
        }
        None if fallback_eof => {
            field.len_to_eof = true;
        }
        None => {}
    }
    Ok(())
}

fn is_simple_ident(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn map_scalar_type(ty: &str) -> Option<(&'static str, Option<&'static str>)> {
    match ty {
        "u1" => Some(("u8", None)),
        "s1" => Some(("i8", None)),
        "u2" => Some(("u16", None)),
        "u2le" => Some(("u16", Some("little"))),
        "u2be" => Some(("u16", Some("big"))),
        "s2" => Some(("i16", None)),
        "s2le" => Some(("i16", Some("little"))),
        "s2be" => Some(("i16", Some("big"))),
        "u4" => Some(("u32", None)),
        "u4le" => Some(("u32", Some("little"))),
        "u4be" => Some(("u32", Some("big"))),
        "s4" => Some(("i32", None)),
        "s4le" => Some(("i32", Some("little"))),
        "s4be" => Some(("i32", Some("big"))),
        "u8" => Some(("u64", None)),
        "u8le" => Some(("u64", Some("little"))),
        "u8be" => Some(("u64", Some("big"))),
        "s8" => Some(("i64", None)),
        "s8le" => Some(("i64", Some("little"))),
        "s8be" => Some(("i64", Some("big"))),
        "f4" => Some(("f32", None)),
        "f4le" => Some(("f32", Some("little"))),
        "f4be" => Some(("f32", Some("big"))),
        "f8" => Some(("f64", None)),
        "f8le" => Some(("f64", Some("little"))),
        "f8be" => Some(("f64", Some("big"))),
        _ => None,
    }
}

/// The enum a field names with `enum:`. `labels` is empty if it names none or an unknown one.
#[derive(Debug, Default)]
struct FieldEnum {
    name: String,
    labels: Rc<BTreeMap<i128, String>>,
}

fn resolve_field_enum(
    ctx: &ConvertCtx<'_>,
    scope_enums: &HashMap<String, KsyEnum>,
    entries: &[(String, YamlValue)],
) -> FieldEnum {
    let Some(enum_name) = map_get(entries, "enum").and_then(YamlValue::as_scalar_string) else {
        return FieldEnum::default();
    };
    let key = enum_name.trim();
    let labels = scope_enums
        .get(key)
        .or_else(|| ctx.root_enums.get(key))
        .map(|e| Rc::clone(&e.variants))
        .unwrap_or_default();
    FieldEnum {
        name: key.to_owned(),
        labels,
    }
}

fn parse_contents_bytes(val: &YamlValue) -> Option<(Vec<u8>, bool)> {
    match val {
        YamlValue::Str(s) => {
            let bytes = s.as_bytes().to_vec();
            let printable = !bytes.is_empty() && bytes.iter().all(|b| (0x20..=0x7E).contains(b));
            Some((bytes, printable))
        }
        YamlValue::ByteStr { raw, .. } => {
            let printable = !raw.is_empty() && raw.iter().all(|b| (0x20..=0x7E).contains(b));
            Some((raw.clone(), printable))
        }
        YamlValue::Seq(items) => {
            let mut bytes = Vec::new();
            for item in items {
                match item {
                    YamlValue::Int(n) if (0..=255).contains(n) => bytes.push(*n as u8),
                    YamlValue::Str(s) => bytes.extend_from_slice(s.as_bytes()),
                    YamlValue::ByteStr { raw, .. } => bytes.extend_from_slice(raw),
                    _ => return None,
                }
            }
            let printable = !bytes.is_empty() && bytes.iter().all(|b| (0x20..=0x7E).contains(b));
            Some((bytes, printable))
        }
        _ => None,
    }
}

fn write_toml_top_field(out: &mut String, field: &TomlField) {
    writeln!(out, "[[fields]]").expect("writing to String");
    writeln!(out, "name = \"{}\"", escape_toml(&field.name)).expect("writing to String");
    writeln!(out, "kind = \"{}\"", field.kind).expect("writing to String");
    if let Some(e) = field.endian {
        writeln!(out, "endian = \"{e}\"").expect("writing to String");
    }
    if let Some(c) = field.color {
        writeln!(out, "color = \"{c}\"").expect("writing to String");
    }
    if let Some(len) = field.len {
        writeln!(out, "len = {len}").expect("writing to String");
    }
    if let Some(lf) = &field.len_from {
        writeln!(out, "len_from = \"{}\"", escape_toml(lf)).expect("writing to String");
    }
    if field.len_to_eof {
        writeln!(out, "len_to_eof = true").expect("writing to String");
    }
    if let Some(count) = field.count {
        writeln!(out, "count = {count}").expect("writing to String");
    }
    if let Some(cf) = &field.count_from {
        writeln!(out, "count_from = \"{}\"", escape_toml(cf)).expect("writing to String");
    }
    if !field.enum_values.is_empty() {
        writeln!(
            out,
            "enum_values = {}",
            format_enum_inline(&field.enum_values)
        )
        .expect("writing to String");
    }
    if !field.bits.is_empty() {
        writeln!(out, "bits = [").expect("writing to String");
        for bf in &field.bits {
            if bf.enum_values.is_empty() {
                writeln!(
                    out,
                    "  {{ name = \"{}\", offset = {}, width = {} }},",
                    escape_toml(&bf.name),
                    bf.offset,
                    bf.width
                )
                .expect("writing to String");
            } else {
                writeln!(
                    out,
                    "  {{ name = \"{}\", offset = {}, width = {}, enum_values = {} }},",
                    escape_toml(&bf.name),
                    bf.offset,
                    bf.width,
                    format_enum_inline(&bf.enum_values)
                )
                .expect("writing to String");
            }
        }
        writeln!(out, "]").expect("writing to String");
    }
    if !field.fields.is_empty() {
        writeln!(out, "fields = [").expect("writing to String");
        for child in &field.fields {
            writeln!(out, "  {},", format_inline_field(child)).expect("writing to String");
        }
        writeln!(out, "]").expect("writing to String");
    }
    if !field.item_fields.is_empty() {
        writeln!(out, "item_fields = [").expect("writing to String");
        for child in &field.item_fields {
            writeln!(out, "  {},", format_inline_field(child)).expect("writing to String");
        }
        writeln!(out, "]").expect("writing to String");
    }
    writeln!(out).expect("writing to String");
}

fn format_inline_field(field: &TomlField) -> String {
    let mut parts = vec![
        format!("name = \"{}\"", escape_toml(&field.name)),
        format!("kind = \"{}\"", field.kind),
    ];
    if let Some(e) = field.endian {
        parts.push(format!("endian = \"{e}\""));
    }
    if let Some(c) = field.color {
        parts.push(format!("color = \"{c}\""));
    }
    if let Some(len) = field.len {
        parts.push(format!("len = {len}"));
    }
    if let Some(lf) = &field.len_from {
        parts.push(format!("len_from = \"{}\"", escape_toml(lf)));
    }
    if field.len_to_eof {
        parts.push("len_to_eof = true".to_owned());
    }
    if let Some(count) = field.count {
        parts.push(format!("count = {count}"));
    }
    if let Some(cf) = &field.count_from {
        parts.push(format!("count_from = \"{}\"", escape_toml(cf)));
    }
    if !field.enum_values.is_empty() {
        parts.push(format!(
            "enum_values = {}",
            format_enum_inline(&field.enum_values)
        ));
    }
    if !field.bits.is_empty() {
        let bit_items: Vec<String> = field
            .bits
            .iter()
            .map(|bf| {
                if bf.enum_values.is_empty() {
                    format!(
                        "{{ name = \"{}\", offset = {}, width = {} }}",
                        escape_toml(&bf.name),
                        bf.offset,
                        bf.width
                    )
                } else {
                    format!(
                        "{{ name = \"{}\", offset = {}, width = {}, enum_values = {} }}",
                        escape_toml(&bf.name),
                        bf.offset,
                        bf.width,
                        format_enum_inline(&bf.enum_values)
                    )
                }
            })
            .collect();
        parts.push(format!("bits = [{}]", bit_items.join(", ")));
    }
    if !field.fields.is_empty() {
        let children: Vec<String> = field.fields.iter().map(format_inline_field).collect();
        parts.push(format!("fields = [{}]", children.join(", ")));
    }
    if !field.item_fields.is_empty() {
        let children: Vec<String> = field.item_fields.iter().map(format_inline_field).collect();
        parts.push(format!("item_fields = [{}]", children.join(", ")));
    }
    format!("{{ {} }}", parts.join(", "))
}

fn format_enum_inline(map: &BTreeMap<i128, String>) -> String {
    let entries: Vec<String> = map
        .iter()
        .map(|(k, v)| format!("\"{k}\" = \"{}\"", escape_toml(v)))
        .collect();
    format!("{{ {} }}", entries.join(", "))
}

fn normalize_id(raw: &str) -> String {
    let clean: String = raw
        .trim()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    let trimmed = clean.trim_matches('_');
    if trimmed.is_empty() {
        "imported_ksy".to_owned()
    } else {
        trimmed.to_owned()
    }
}

fn humanize_ident(id: &str) -> String {
    let parts: Vec<String> = id
        .split('_')
        .filter(|s| !s.is_empty())
        .map(|word| {
            let mut chars = word.chars();
            match chars.next() {
                Some(first) => {
                    let mut s = first.to_uppercase().to_string();
                    s.push_str(chars.as_str());
                    s
                }
                None => String::new(),
            }
        })
        .collect();
    if parts.is_empty() {
        "Imported Kaitai Schema".to_owned()
    } else {
        parts.join(" ")
    }
}

fn normalize_ext(raw: &str) -> Option<String> {
    let clean = raw.trim().trim_start_matches('.').to_ascii_lowercase();
    if clean.is_empty()
        || clean
            .chars()
            .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\'))
    {
        None
    } else {
        Some(clean)
    }
}

/// Escapes `raw` for a TOML basic string. [`is_unsafe_text_char`] characters are written as
/// `\uXXXX`, so the generated schema shows them instead of hiding or reordering text; the parsed
/// value is unchanged.
fn escape_toml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if is_unsafe_text_char(c) => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

/// Writes the [`is_unsafe_text_char`] characters of a conversion note as visible `\u{..}`
/// escapes. Notes quote ids and other text from the `.ksy` file, and they are printed by
/// `import-ksy` and shown in the GUI as well as kept as comments.
fn escape_note(note: String) -> String {
    if !note.chars().any(is_unsafe_text_char) {
        return note;
    }
    let mut out = String::with_capacity(note.len() + 16);
    for ch in note.chars() {
        if is_unsafe_text_char(ch) {
            let _ = write!(out, "{}", ch.escape_unicode());
        } else {
            out.push(ch);
        }
    }
    out
}

/// Collects where a `.ksy` spec came from and under which license, to keep as comments at the top
/// of the converted schema: `meta.title`/`meta.id`, `meta.license`, `meta.xref` entries and
/// copyright lines from `doc` text or YAML comments. Warns when `meta.license` is missing or not in
/// [`COMPATIBLE_KSY_LICENSES`].
fn ksy_provenance(
    ksy_src: &str,
    meta: Option<&YamlValue>,
    warnings: &mut Vec<String>,
) -> Vec<String> {
    let meta_str = |key: &str| {
        meta.and_then(|m| map_get_str(m, key))
            .map(str::trim)
            .filter(|s| !s.is_empty())
    };
    let mut lines = Vec::new();
    match (meta_str("title"), meta_str("id")) {
        (Some(title), Some(id)) => lines.push(format!("Source: {title} (id: {id})")),
        (Some(title), None) => lines.push(format!("Source: {title}")),
        (None, Some(id)) => lines.push(format!("Source: {id}")),
        (None, None) => {}
    }
    match meta_str("license") {
        Some(license) => {
            lines.push(format!("License: {license}"));
            if !ksy_license_is_compatible(license) {
                warnings.push(format!(
                    "meta.license `{}` is not one of {}: check that its terms allow redistribution \
                     under MIT OR Apache-2.0 before sharing or contributing this schema",
                    truncate_chars(license, MAX_PROVENANCE_LINE_CHARS),
                    COMPATIBLE_KSY_LICENSES.join(", ")
                ));
            }
        }
        None => warnings.push(
            "meta.license is missing: check the upstream license before sharing or contributing \
             this schema"
                .to_owned(),
        ),
    }
    if let Some(YamlValue::Map(meta_entries)) = meta
        && let Some(YamlValue::Map(xrefs)) = map_get(meta_entries, "xref")
    {
        for (key, value) in xrefs {
            let values = match value {
                YamlValue::Seq(items) => items.iter().filter_map(yaml_scalar_text).collect(),
                other => yaml_scalar_text(other).into_iter().collect::<Vec<_>>(),
            };
            for value in values {
                lines.push(format!("Reference: {key}: {value}"));
            }
        }
    }
    // Copyright lines are usually in `doc` block scalars or YAML comments, which the YAML subset
    // parser drops, so they are taken from the source text.
    for raw in ksy_src.lines() {
        let mut line = raw.trim();
        line = line.strip_prefix('#').unwrap_or(line).trim_start();
        for key in ["- doc:", "doc:"] {
            if let Some(rest) = line.strip_prefix(key) {
                line = rest;
            }
        }
        let line = line.trim().trim_matches(['"', '\'']).trim();
        let lower = line.to_ascii_lowercase();
        if lower.contains("copyright") || lower.contains("(c) ") || line.contains('\u{a9}') {
            lines.push(line.to_owned());
        }
    }
    let mut seen = std::collections::HashSet::new();
    lines.retain(|line| seen.insert(line.clone()));
    lines.truncate(MAX_PROVENANCE_LINES);
    lines
        .into_iter()
        .map(|line| truncate_chars(&line, MAX_PROVENANCE_LINE_CHARS))
        .collect()
}

/// Whether an SPDX license expression has an alternative in [`COMPATIBLE_KSY_LICENSES`].
/// Expressions that combine licenses with `AND` or add an exception with `WITH` always get a
/// warning.
fn ksy_license_is_compatible(expression: &str) -> bool {
    let upper = expression.to_ascii_uppercase();
    if upper.contains(" AND ") || upper.contains(" WITH ") {
        return false;
    }
    expression
        .split(['(', ')'])
        .flat_map(|part| part.split(" OR ").flat_map(|p| p.split(" or ")))
        .map(str::trim)
        .any(|alternative| {
            COMPATIBLE_KSY_LICENSES
                .iter()
                .any(|known| known.eq_ignore_ascii_case(alternative))
        })
}

fn yaml_scalar_text(value: &YamlValue) -> Option<String> {
    match value {
        YamlValue::Str(text) | YamlValue::ByteStr { text, .. } => Some(text.trim().to_owned()),
        YamlValue::Int(n) => Some(n.to_string()),
        _ => None,
    }
    .filter(|text| !text.is_empty())
}

/// The first `max` characters of `text`, followed by `...` if it has more.
fn truncate_chars(text: &str, max: usize) -> String {
    match text.char_indices().nth(max) {
        Some((end, _)) => format!("{}...", &text[..end]),
        None => text.to_owned(),
    }
}

/// Text for a TOML comment: [`is_unsafe_text_char`] characters become spaces. TOML does not allow
/// control characters in comments, and the others can make a comment read differently from what
/// it contains.
fn sanitize_comment(raw: &str) -> String {
    raw.chars()
        .map(|c| if is_unsafe_text_char(c) { ' ' } else { c })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;

    /// The root `seq` holds `fan_out` fields of type `t1`, `t1`..`t4` each hold `fan_out` fields of
    /// the next type and `t5` holds `fan_out` fields of `leaf_type`: `fan_out^6` leaves in all.
    fn fan_out_ksy(fan_out: usize, leaf_type: &str) -> String {
        let mut ksy = String::from("meta:\n  id: fan_out\n  endian: le\nseq:\n");
        for i in 0..fan_out {
            write!(ksy, "  - id: f{i}\n    type: t1\n").unwrap();
        }
        ksy.push_str("types:\n");
        for level in 1..=5 {
            write!(ksy, "  t{level}:\n    seq:\n").unwrap();
            let child = if level < 5 {
                format!("t{}", level + 1)
            } else {
                leaf_type.to_owned()
            };
            for i in 0..fan_out {
                write!(ksy, "      - id: f{i}\n        type: {child}\n").unwrap();
            }
        }
        ksy
    }

    fn too_large_msg<T: std::fmt::Debug>(res: Result<T, KsyError>) -> String {
        match res {
            Err(KsyError::TooLarge(msg)) => msg,
            other => panic!("expected KsyError::TooLarge, got {other:?}"),
        }
    }

    #[test]
    fn user_type_fan_out_stops_at_the_field_budget() {
        let ksy = fan_out_ksy(3, "u1");
        // 3 + 9 + 27 + 81 + 243 structs plus 3^6 = 729 leaves.
        let exact = KsyLimits {
            max_fields: 1092,
            ..KSY_LIMITS
        };
        let report = import_ksy_with_limits(&ksy, exact).unwrap();
        assert_eq!(report.toml.matches("kind = \"u8\"").count(), 729);
        assert_eq!(report.toml.matches("kind = \"struct\"").count(), 363);

        let tight = KsyLimits {
            max_fields: 1091,
            ..KSY_LIMITS
        };
        assert!(too_large_msg(import_ksy_with_limits(&ksy, tight)).contains("1091 fields"));
    }

    #[test]
    fn enum_labels_beyond_the_entry_budget_are_omitted_with_a_warning() {
        let ksy = "meta:\n  id: enums\n  endian: le\nseq:\n\
                   - id: a\n    type: u1\n    enum: e\n\
                   - id: b\n    type: u1\n    enum: e\n\
                   - id: c\n    type: b4\n    enum: e\n\
                   - id: d\n    type: b4\n    enum: e\n\
                   - id: z\n    type: u1\n    enum: e\n\
                   enums:\n  e:\n    0: zero\n    1: one\n    2: two\n";
        let all = import_ksy_with_limits(ksy, KSY_LIMITS).unwrap();
        assert_eq!(all.toml.matches("enum_values").count(), 5);
        assert!(!all.warnings.iter().any(|w| w.contains("enum labels")));

        // Room for two copies of the 3-entry enum: `a` and `b` keep their labels, the bitfield
        // members `c` and `d` and the field `z` lose theirs, and one warning names them.
        let tight = KsyLimits {
            max_enum_entries: 8,
            ..KSY_LIMITS
        };
        let report = import_ksy_with_limits(ksy, tight).unwrap();
        assert_eq!(report.toml.matches("enum_values").count(), 2);
        let notes: Vec<_> = report
            .warnings
            .iter()
            .filter(|w| w.contains("enum labels"))
            .collect();
        assert_eq!(
            notes,
            [
                "omitted enum labels from 3 field(s) whose enum would take the converted schema \
                 over 8 enum entries: field 'c' (enum 'e'), field 'd' (enum 'e'), field 'z' \
                 (enum 'e')"
            ]
        );
        SchemaSpec::from_toml(&report.toml).unwrap();
    }

    /// The name of each top-level field of the converted schema, with the number of enum labels
    /// it kept.
    fn enum_label_counts(report: &KsyImportReport) -> Vec<(String, usize)> {
        SchemaSpec::from_toml(&report.toml)
            .unwrap()
            .fields
            .iter()
            .map(|f| (f.name.clone(), f.enum_values.len()))
            .collect()
    }

    #[test]
    fn enum_labels_that_still_fit_are_kept_and_the_warning_names_the_rest() {
        // `big` takes 8 of the 10 entries, so the 5 of `mid` no longer fit but the 2 of `small`
        // still do.
        let mut ksy = String::from("meta:\n  id: first_fit\n  endian: le\nseq:\n");
        for (field, enum_name) in [("big", "a"), ("mid", "b"), ("small", "c")] {
            write!(
                ksy,
                "  - id: {field}\n    type: u1\n    enum: {enum_name}\n"
            )
            .unwrap();
        }
        ksy.push_str("enums:\n");
        for (enum_name, entries) in [("a", 8), ("b", 5), ("c", 2)] {
            writeln!(ksy, "  {enum_name}:").unwrap();
            for i in 0..entries {
                writeln!(ksy, "    {i}: {enum_name}{i}").unwrap();
            }
        }
        let limits = KsyLimits {
            max_enum_entries: 10,
            ..KSY_LIMITS
        };
        let report = import_ksy_with_limits(&ksy, limits).unwrap();
        assert_eq!(
            enum_label_counts(&report),
            [
                ("big".to_owned(), 8),
                ("mid".to_owned(), 0),
                ("small".to_owned(), 2)
            ]
        );
        assert!(
            report.warnings.contains(
                &"omitted enum labels from 1 field(s) whose enum would take the converted \
                  schema over 10 enum entries: field 'mid' (enum 'b')"
                    .to_owned()
            ),
            "{:?}",
            report.warnings
        );

        // Only the first few fields are named, with their ids escaped like in other notes.
        let mut many = String::from("meta:\n  id: many\n  endian: le\nseq:\n");
        for i in 0..8 {
            write!(
                many,
                "  - id: \"f{i}\u{202E}\"\n    type: u1\n    enum: e\n"
            )
            .unwrap();
        }
        many.push_str("enums:\n  e:\n    0: zero\n    1: one\n    2: two\n");
        let limits = KsyLimits {
            max_enum_entries: 3,
            ..KSY_LIMITS
        };
        let report = import_ksy_with_limits(&many, limits).unwrap();
        let counts: Vec<usize> = enum_label_counts(&report)
            .into_iter()
            .map(|(_, n)| n)
            .collect();
        assert_eq!(counts, [3, 0, 0, 0, 0, 0, 0, 0]);
        let named: Vec<String> = (1..=5)
            .map(|i| format!("field 'f{i}\\u{{202e}}' (enum 'e')"))
            .collect();
        let expected = format!(
            "omitted enum labels from 7 field(s) whose enum would take the converted schema \
             over 3 enum entries: {} and 2 more",
            named.join(", ")
        );
        assert!(report.warnings.contains(&expected), "{:?}", report.warnings);
    }

    #[test]
    fn enum_label_warning_names_the_fields_of_reused_types_once() {
        // Only `a` keeps the labels of `e`. `rec` is used three times, so its field `kind` is in
        // the converted schema three times: the warning names it once, with that count, which
        // keeps growing after the list of named fields is full (`g` is not named).
        let mut ksy = String::from(
            "meta:\n  id: reuse\n  endian: le\nseq:\n\
             \x20 - id: a\n    type: u1\n    enum: e\n\
             \x20 - id: r1\n    type: rec\n",
        );
        for field in ["b", "c", "d", "f", "g"] {
            write!(ksy, "  - id: {field}\n    type: u1\n    enum: e\n").unwrap();
        }
        ksy.push_str(
            "  - id: r2\n    type: rec\n\
             \x20 - id: r3\n    type: rec\n\
             types:\n  rec:\n    seq:\n      - id: kind\n        type: u1\n        enum: e\n\
             enums:\n  e:\n    0: zero\n    1: one\n    2: two\n",
        );
        let limits = KsyLimits {
            max_enum_entries: 3,
            ..KSY_LIMITS
        };
        let report = import_ksy_with_limits(&ksy, limits).unwrap();
        let notes: Vec<_> = report
            .warnings
            .iter()
            .filter(|w| w.contains("enum labels"))
            .collect();
        assert_eq!(
            notes,
            [
                "omitted enum labels from 8 field(s) whose enum would take the converted schema \
                 over 3 enum entries: field 'kind' (enum 'e') x3, field 'b' (enum 'e'), field \
                 'c' (enum 'e'), field 'd' (enum 'e'), field 'f' (enum 'e') and 1 more"
            ]
        );
        SchemaSpec::from_toml(&report.toml).unwrap();
    }

    #[test]
    fn output_budget_counts_names_notes_enums_and_the_rendered_toml() {
        let limits = KsyLimits {
            max_output_bytes: 4096,
            ..KSY_LIMITS
        };
        let long_name = "n".repeat(5000);
        let names =
            format!("meta:\n  id: big\n  endian: le\nseq:\n  - id: {long_name}\n    type: u1\n");
        assert!(too_large_msg(import_ksy_with_limits(&names, limits)).contains("4096 bytes"));

        // Each `if` note is repeated at every expansion of its type.
        let notes = fan_out_ksy(3, "u1\n        if: x > 0");
        assert!(import_ksy_with_limits(&notes, KSY_LIMITS).is_ok());
        assert!(too_large_msg(import_ksy_with_limits(&notes, limits)).contains("4096 bytes"));

        let mut enums = String::from(
            "meta:\n  id: big\n  endian: le\nseq:\n  - id: a\n    type: u1\n    enum: e\n\
             enums:\n  e:\n",
        );
        for i in 0..5 {
            writeln!(enums, "    {i}: l{i}{}", "l".repeat(998)).unwrap();
        }
        assert!(too_large_msg(import_ksy_with_limits(&enums, limits)).contains("4096 bytes"));

        // Control characters render as 6-byte `\uXXXX` escapes, so only the check on the
        // rendered TOML catches this one. Each name stays under the schema's 256-byte limit.
        let mut escaped = String::from("meta:\n  id: big\n  endian: le\nseq:\n");
        for i in 0..4 {
            write!(
                escaped,
                "  - id: \"f{i}{}\"\n    type: u1\n",
                "\\x01".repeat(200)
            )
            .unwrap();
        }
        assert!(import_ksy_with_limits(&escaped, KSY_LIMITS).is_ok());
        assert!(too_large_msg(import_ksy_with_limits(&escaped, limits)).contains("4096 bytes"));
    }

    #[test]
    fn conversion_stops_at_the_output_budget_before_rendering() {
        // The rendered TOML is measured again at the end, but by then all of it is in memory.
        // Each input here would render to more than 8 times the budget, so conversion itself
        // has to stop it: through the charges for enum labels, for notes and for field names.
        let limits = KsyLimits {
            max_output_bytes: 16 * 1024,
            ..KSY_LIMITS
        };
        let unlimited = KsyLimits {
            max_output_bytes: usize::MAX,
            ..KSY_LIMITS
        };

        // 16 fields sharing an enum of 16 labels of 1,000 bytes.
        let mut labels = String::from("meta:\n  id: labels\n  endian: le\nseq:\n");
        for i in 0..16 {
            write!(labels, "  - id: f{i}\n    type: u1\n    enum: e\n").unwrap();
        }
        labels.push_str("enums:\n  e:\n");
        for i in 0..16 {
            writeln!(labels, "    {i}: l{i:02}{}", "x".repeat(997)).unwrap();
        }

        // A fan-out of items that only produce notes: 16 uses of `t1`, which holds 16 uses of
        // `n`, which holds 16 items that are each noted twice and then skipped.
        let mut notes = String::from("meta:\n  id: notes\n  endian: le\nseq:\n");
        for i in 0..16 {
            write!(notes, "  - id: f{i}\n    type: t1\n").unwrap();
        }
        notes.push_str("types:\n  t1:\n    seq:\n");
        for i in 0..16 {
            write!(notes, "      - id: g{i}\n        type: n\n").unwrap();
        }
        notes.push_str("  n:\n    seq:\n");
        for _ in 0..16 {
            notes.push_str("      - id: a\n        if: x\n        contents: []\n");
        }

        // 500 fields with 255-byte names. The fixed charge of each field stays under the budget
        // for all of them, so only the charge for the length of their names can stop them.
        assert!(500 * MIN_RENDERED_FIELD_BYTES < limits.max_output_bytes);
        let mut names = String::from("meta:\n  id: names\n  endian: le\nseq:\n");
        for i in 0..500 {
            write!(names, "  - id: f{i:04}{}\n    type: u1\n", "n".repeat(250)).unwrap();
        }

        for (what, ksy) in [("labels", labels), ("notes", notes), ("names", names)] {
            let rendered = render_toml(&convert_ksy(&ksy, unlimited).unwrap()).len();
            assert!(
                rendered > 8 * limits.max_output_bytes,
                "{what}: {rendered} bytes"
            );
            let msg = too_large_msg(convert_ksy(&ksy, limits));
            assert!(msg.contains("16384 bytes of TOML"), "{what}: {msg}");
        }
    }

    #[test]
    fn re_reading_large_user_types_is_bounded() {
        // A 2 KB type expanded 64 times re-reads about 128 KB of YAML but emits few fields.
        let mut ksy = String::from("meta:\n  id: work\n  endian: le\nseq:\n");
        for i in 0..64 {
            write!(ksy, "  - id: f{i}\n    type: big\n").unwrap();
        }
        write!(
            ksy,
            "types:\n  big:\n    seq:\n      - id: v\n        type: u1\n        doc: {}\n",
            "d".repeat(2000)
        )
        .unwrap();
        assert!(import_ksy_with_limits(&ksy, KSY_LIMITS).is_ok());
        let limits = KsyLimits {
            max_expansion_work: 64 * 1024,
            ..KSY_LIMITS
        };
        assert!(
            too_large_msg(import_ksy_with_limits(&ksy, limits)).contains("65536 bytes of YAML")
        );
    }
}
