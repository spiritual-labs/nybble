use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::path::Path;

use thiserror::Error;

use crate::schema::{SchemaError, SchemaSpec};

const MAX_KSY_DEPTH: usize = 6;

/// Errors produced when converting a Kaitai Struct (`.ksy`) specification to Nybble `.toml`.
#[derive(Debug, Error)]
pub enum KsyError {
    /// Underlying filesystem error.
    #[error("Kaitai schema I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// YAML syntax or structure error in the `.ksy` input.
    #[error("Kaitai YAML parse error: {0}")]
    YamlParse(String),
    /// Generated TOML failed Nybble schema validation.
    #[error("generated TOML schema invalid: {0}")]
    SchemaValidation(#[from] SchemaError),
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
    /// Non-fatal conversion notes for dynamic `.ksy` features omitted or approximated.
    pub warnings: Vec<String>,
}

/// Reads and converts a `.ksy` file from disk into a validated Nybble `.toml` schema.
pub fn import_ksy_file(path: impl AsRef<Path>) -> Result<KsyImportReport, KsyError> {
    let src = std::fs::read_to_string(path)?;
    import_ksy_to_toml(&src)
}

/// Converts a Kaitai Struct (`.ksy`) YAML specification string into a validated Nybble `.toml` schema.
pub fn import_ksy_to_toml(ksy_src: &str) -> Result<KsyImportReport, KsyError> {
    let root = parse_yaml(ksy_src)?;
    let YamlValue::Map(root_entries) = &root else {
        return Err(KsyError::YamlParse(
            "expected top-level YAML mapping in .ksy file".to_owned(),
        ));
    };

    let meta = map_get(root_entries, "meta");
    let raw_id = meta
        .and_then(|m| map_get_str(m, "id"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("imported_ksy");
    let id = normalize_id(raw_id);
    let name = meta
        .and_then(|m| map_get_str(m, "title"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .unwrap_or_else(|| humanize_ident(&id));

    let mut warnings = Vec::new();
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
    if let Some(ext_val) = meta.and_then(|m| match m {
        YamlValue::Map(entries) => map_get(entries, "file-extension"),
        _ => None,
    }) {
        match ext_val {
            YamlValue::Str(s) => {
                if let Some(clean) = normalize_ext(s) {
                    extensions.push(clean);
                }
            }
            YamlValue::Seq(items) => {
                for item in items {
                    if let Some(s) = item.as_scalar_string()
                        && let Some(clean) = normalize_ext(&s)
                    {
                        extensions.push(clean);
                    }
                }
            }
            _ => {}
        }
    }

    if map_get(root_entries, "instances").is_some() {
        warnings.push(
            "skipped `instances` (offset/expression evaluation is non-declarative)".to_owned(),
        );
    }
    if map_get(root_entries, "params").is_some() {
        warnings.push("skipped parameterized top-level `params`".to_owned());
    }

    let enums = parse_enums(map_get(root_entries, "enums"));
    let types = parse_types(map_get(root_entries, "types"));
    let mut magics: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut ctx = ConvertCtx {
        default_endian: endian,
        bit_endian_le,
        root_enums: &enums,
        root_types: &types,
        warnings: &mut warnings,
        magics: &mut magics,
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

    let mut out = String::new();
    writeln!(out, "# Converted from Kaitai Struct (.ksy) specification")
        .expect("writing to String");
    for w in &warnings {
        writeln!(out, "# NOTE: {}", sanitize_comment(w)).expect("writing to String");
    }
    writeln!(out, "name = \"{}\"", escape_toml(&name)).expect("writing to String");
    writeln!(out, "id = \"{}\"", escape_toml(&id)).expect("writing to String");
    writeln!(out, "endian = \"{endian}\"").expect("writing to String");
    if !extensions.is_empty() {
        let joined: Vec<String> = extensions
            .iter()
            .map(|e| format!("\"{}\"", escape_toml(e)))
            .collect();
        writeln!(out, "extensions = [{}]", joined.join(", ")).expect("writing to String");
    }
    writeln!(out).expect("writing to String");

    for (offset, bytes) in &magics {
        let hex: Vec<String> = bytes.iter().map(|b| format!("{b:02X}")).collect();
        writeln!(out, "[[magics]]").expect("writing to String");
        writeln!(out, "offset = {offset}").expect("writing to String");
        writeln!(out, "hex = \"{}\"", hex.join(" ")).expect("writing to String");
        writeln!(out).expect("writing to String");
    }

    for field in &fields {
        write_toml_top_field(&mut out, field);
    }

    SchemaSpec::from_toml(&out)?;

    Ok(KsyImportReport {
        id,
        name,
        toml: out,
        field_count: fields.len(),
        warnings,
    })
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
    let (val, next_idx) = parse_yaml_block(&lines, 0, lines[0].indent)?;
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

fn parse_yaml_block(
    lines: &[YamlLine],
    idx: usize,
    expected_indent: usize,
) -> Result<(YamlValue, usize), KsyError> {
    if idx >= lines.len() {
        return Ok((YamlValue::Null, idx));
    }
    if lines[idx].text == "-" || lines[idx].text.starts_with("- ") {
        parse_yaml_seq(lines, idx, expected_indent)
    } else {
        parse_yaml_map(lines, idx, expected_indent)
    }
}

fn parse_yaml_seq(
    lines: &[YamlLine],
    mut idx: usize,
    seq_indent: usize,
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
                let (val, next_i) = parse_yaml_block(lines, idx, lines[idx].indent)?;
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
                    let (nested, next_i) = parse_yaml_block(lines, idx, lines[idx].indent)?;
                    idx = next_i;
                    nested
                } else {
                    YamlValue::Null
                }
            } else {
                let scalar = parse_inline_yaml_value(v_str, line.line_no)?;
                idx += 1;
                scalar
            };
            entries.push((unquote_yaml_key(k), first_val));

            if idx < lines.len()
                && lines[idx].indent > seq_indent
                && !(lines[idx].text == "-" || lines[idx].text.starts_with("- "))
            {
                let sibling_indent = lines[idx].indent;
                let (more, next_i) = parse_yaml_map(lines, idx, sibling_indent)?;
                if let YamlValue::Map(more_entries) = more {
                    entries.extend(more_entries);
                }
                idx = next_i;
            }
            items.push(YamlValue::Map(entries));
        } else {
            items.push(parse_inline_yaml_value(rest, line.line_no)?);
            idx += 1;
        }
    }
    Ok((YamlValue::Seq(items), idx))
}

fn parse_yaml_map(
    lines: &[YamlLine],
    mut idx: usize,
    map_indent: usize,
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
                line.line_no, line.text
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
                let (val, next_i) = parse_yaml_block(lines, idx, lines[idx].indent)?;
                entries.push((key, val));
                idx = next_i;
            } else {
                entries.push((key, YamlValue::Null));
            }
        } else {
            let val = parse_inline_yaml_value(v_str, line.line_no)?;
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

fn parse_inline_yaml_value(raw: &str, line_no: usize) -> Result<YamlValue, KsyError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || matches!(trimmed, "null" | "~") {
        return Ok(YamlValue::Null);
    }
    if trimmed.starts_with('[') && trimmed.ends_with(']') {
        let items = split_flow_items(&trimmed[1..trimmed.len() - 1], line_no)?;
        let parsed = items
            .into_iter()
            .map(|item| parse_inline_yaml_value(&item, line_no))
            .collect::<Result<Vec<_>, _>>()?;
        return Ok(YamlValue::Seq(parsed));
    }
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        let items = split_flow_items(&trimmed[1..trimmed.len() - 1], line_no)?;
        let mut entries = Vec::new();
        for item in items {
            let (k, v) = split_yaml_key_val(&item).ok_or_else(|| {
                KsyError::YamlParse(format!(
                    "line {line_no}: invalid flow mapping entry '{item}'"
                ))
            })?;
            entries.push((unquote_yaml_key(k), parse_inline_yaml_value(v, line_no)?));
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

fn split_flow_items(inner: &str, line_no: usize) -> Result<Vec<String>, KsyError> {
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
                        items.push(slice.to_owned());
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
        items.push(tail.to_owned());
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
    variants: BTreeMap<i128, String>,
}

#[derive(Debug, Clone)]
struct KsyType {
    endian: Option<&'static str>,
    seq: Vec<YamlValue>,
    enums: HashMap<String, KsyEnum>,
    types: HashMap<String, KsyType>,
}

fn parse_enums(val: Option<&YamlValue>) -> HashMap<String, KsyEnum> {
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
                let label = match raw_v {
                    YamlValue::Str(s) => s.clone(),
                    YamlValue::ByteStr { text, .. } => text.clone(),
                    YamlValue::Map(m) => map_get_str(raw_v, "id")
                        .map(str::to_owned)
                        .or_else(|| m.first().and_then(|(_, v)| v.as_scalar_string()))
                        .unwrap_or_else(|| raw_k.clone()),
                    _ => raw_v.as_scalar_string().unwrap_or_else(|| raw_k.clone()),
                };
                variants.insert(k_num, label);
            }
        }
        if !variants.is_empty() {
            out.insert(enum_name.clone(), KsyEnum { variants });
        }
    }
    out
}

fn parse_types(val: Option<&YamlValue>) -> HashMap<String, KsyType> {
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
        let enums = parse_enums(map_get(type_entries, "enums"));
        let types = parse_types(map_get(type_entries, "types"));
        out.insert(
            type_name.clone(),
            KsyType {
                endian,
                seq,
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
    enum_values: BTreeMap<i128, String>,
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
    enum_values: BTreeMap<i128, String>,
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
            enum_values: BTreeMap::new(),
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
}

struct BitRunItem {
    name: String,
    width: u8,
    enum_values: BTreeMap<i128, String>,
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
            ctx.warnings.push(format!(
                "field '{raw_id}': conditional `if` predicate ignored (rendered unconditionally)"
            ));
        }
        if map_get(entries, "process").is_some() {
            ctx.warnings.push(format!(
                "field '{raw_id}': `process` transform is unsupported in declarative schemas"
            ));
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
                let b_enum = resolve_enum_map(ctx, scope_enums, next_entries);
                bit_run.push(BitRunItem {
                    name: b_name,
                    width: w,
                    enum_values: b_enum,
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
                if total_bits > 8 {
                    field.endian = Some(if run_le { "little" } else { "big" });
                }
                field.color = Some("metadata");
                let mut cursor_le = 0u8;
                let mut cursor_be = total_bits as u8;
                for item in bit_run {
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
                        enum_values: item.enum_values,
                    });
                }
                static_offset =
                    static_offset.and_then(|off| off.checked_add((total_bits / 8) as u64));
                out.push(field);
                continue;
            } else {
                let byte_len = total_bits.div_ceil(8) as u64;
                ctx.warnings.push(format!(
                    "bitfield group near '{raw_id}' totaled {total_bits} bits (not 8/16/32/64); mapped as {byte_len}-byte opaque block"
                ));
                let mut field = TomlField::new(format!("{raw_id}_bits"), "bytes");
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
            if let Some(repeat_mode) =
                map_get(entries, "repeat").and_then(YamlValue::as_scalar_string)
            {
                field = wrap_repeat_field(ctx, &raw_id, entries, &repeat_mode, field);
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
            ctx.warnings.push(format!(
                "field '{raw_id}': skipped empty `contents` assertion"
            ));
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
        ctx.warnings.push(format!(
            "field '{raw_id}': dynamic `switch-on` mapped to bounded bytes/tail placeholder"
        ));
        let mut f = TomlField::new(raw_id, "bytes");
        apply_size_spec(&mut f, size_val, size_eos, true, ctx.warnings, raw_id);
        return Ok(Some(f));
    }

    let type_str = type_val.and_then(YamlValue::as_scalar_string);
    let enum_values = resolve_enum_map(ctx, scope_enums, entries);

    match type_str.as_deref().map(str::trim) {
        None | Some("") => {
            let mut f = TomlField::new(raw_id, "bytes");
            apply_size_spec(&mut f, size_val, size_eos, true, ctx.warnings, raw_id);
            Ok(Some(f))
        }
        Some(ty) if map_scalar_type(ty).is_some() => {
            let (kind, endian_override) = map_scalar_type(ty).expect("mapped scalar");
            let mut f = TomlField::new(raw_id, kind);
            f.endian = endian_override;
            f.enum_values = enum_values;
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
            apply_size_spec(&mut f, size_val, size_eos, true, ctx.warnings, raw_id);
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
                ctx.warnings.push(format!(
                    "field '{raw_id}': ignored type arguments in '{custom}'"
                ));
            }
            if let Some(sub) = scope_types
                .get(base_name)
                .or_else(|| ctx.root_types.get(base_name))
                .cloned()
            {
                if size_val.is_some() || size_eos {
                    ctx.warnings.push(format!(
                        "field '{raw_id}': isolated substream `size`/`size-eos` on custom type '{base_name}' is parsed in main stream"
                    ));
                }
                if depth + 1 >= MAX_KSY_DEPTH || active_types.iter().any(|t| t == base_name) {
                    ctx.warnings.push(format!(
                        "field '{raw_id}': recursion or nesting limit reached for type '{base_name}'"
                    ));
                    let mut f = TomlField::new(raw_id, "bytes");
                    apply_size_spec(&mut f, size_val, size_eos, true, ctx.warnings, raw_id);
                    return Ok(Some(f));
                }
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
                ctx.warnings.push(format!(
                    "field '{raw_id}': unknown external/dynamic type '{base_name}' mapped as raw bytes"
                ));
                let mut f = TomlField::new(raw_id, "bytes");
                apply_size_spec(&mut f, size_val, size_eos, true, ctx.warnings, raw_id);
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
) -> TomlField {
    match repeat_mode.trim() {
        "expr" => {
            if let Some(expr_val) = map_get(entries, "repeat-expr") {
                if let Some(n) = expr_val.as_int().and_then(|v| u64::try_from(v).ok()) {
                    let mut arr = TomlField::new(raw_id, "array");
                    arr.count = Some(n);
                    arr.item_fields = vec![inner];
                    return arr;
                }
                if let Some(ident) = expr_val.as_scalar_string()
                    && is_simple_ident(ident.trim())
                {
                    let mut arr = TomlField::new(raw_id, "array");
                    arr.count_from = Some(ident.trim().to_owned());
                    arr.item_fields = vec![inner];
                    return arr;
                }
            }
            ctx.warnings.push(format!(
                "field '{raw_id}': unsupported `repeat-expr` expression; capped to 1 item"
            ));
            let mut arr = TomlField::new(raw_id, "array");
            arr.count = Some(1);
            arr.item_fields = vec![inner];
            arr
        }
        other => {
            ctx.warnings.push(format!(
                "field '{raw_id}': `repeat: {other}` is dynamic; capped to 1 preview item"
            ));
            let mut arr = TomlField::new(raw_id, "array");
            arr.count = Some(1);
            arr.item_fields = vec![inner];
            arr
        }
    }
}

fn apply_size_spec(
    field: &mut TomlField,
    size_val: Option<&YamlValue>,
    size_eos: bool,
    fallback_eof: bool,
    warnings: &mut Vec<String>,
    raw_id: &str,
) {
    if size_eos {
        field.len_to_eof = true;
        return;
    }
    match size_val {
        Some(v) => {
            if let Some(n) = v.as_int().and_then(|n| u64::try_from(n).ok()) {
                field.len = Some(n);
            } else if let Some(expr) = v.as_scalar_string() {
                let trimmed = expr.trim();
                if is_simple_ident(trimmed) {
                    field.len_from = Some(trimmed.to_owned());
                } else {
                    warnings.push(format!(
                        "field '{raw_id}': complex size expression '{trimmed}' mapped as len_to_eof"
                    ));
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

fn resolve_enum_map(
    ctx: &ConvertCtx<'_>,
    scope_enums: &HashMap<String, KsyEnum>,
    entries: &[(String, YamlValue)],
) -> BTreeMap<i128, String> {
    let Some(enum_name) = map_get(entries, "enum").and_then(YamlValue::as_scalar_string) else {
        return BTreeMap::new();
    };
    let key = enum_name.trim();
    scope_enums
        .get(key)
        .or_else(|| ctx.root_enums.get(key))
        .map(|e| e.variants.clone())
        .unwrap_or_default()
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

fn escape_toml(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(out, "\\u{:04X}", c as u32);
            }
            c => out.push(c),
        }
    }
    out
}

fn sanitize_comment(raw: &str) -> String {
    raw.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}
