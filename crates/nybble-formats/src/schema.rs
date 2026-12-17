use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;

use nybble_core::{
    Adler32, ByteSource, CrcParams, Endianness, InspectorField, crc32_source, parse_hex_pattern,
};
use serde::Deserialize;
use thiserror::Error;

use crate::parser::{ColorTag, ExpandToken, IdGen, NodeEditHint, ParseLimits, StructureNode};
use crate::reader::{
    format_ascii_fixed, read_bytes, read_u16, read_u32, read_u64, read_vec_bounded,
};

const MAX_SCHEMA_DEPTH: usize = 8;
const MAX_EVAL_STEPS: usize = 4096;
const MAX_VERIFY_BYTES: u64 = 16 * 1024 * 1024;

/// Errors produced when loading or validating declarative `.toml` format schemas.
#[derive(Debug, Error)]
pub enum SchemaError {
    /// Underlying filesystem error.
    #[error("schema I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// TOML syntax or deserialization error.
    #[error("schema TOML parse error: {0}")]
    Toml(#[from] toml::de::Error),
    /// Semantic validation error (bad magic hex, invalid nesting, missing length).
    #[error("invalid schema: {0}")]
    Validation(String),
}

/// Default or per-field byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SchemaEndian {
    #[default]
    Little,
    Big,
}

impl SchemaEndian {
    fn is_le(self) -> bool {
        matches!(self, Self::Little)
    }

    fn to_core(self) -> Endianness {
        match self {
            Self::Little => Endianness::Little,
            Self::Big => Endianness::Big,
        }
    }
}

/// Optional semantic tint override inside a schema field.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SchemaColor {
    Signature,
    Header,
    Metadata,
    Table,
    Directory,
    Payload,
    Footer,
}

impl From<SchemaColor> for ColorTag {
    fn from(value: SchemaColor) -> Self {
        match value {
            SchemaColor::Signature => Self::Signature,
            SchemaColor::Header => Self::Header,
            SchemaColor::Metadata => Self::Metadata,
            SchemaColor::Table => Self::Table,
            SchemaColor::Directory => Self::Directory,
            SchemaColor::Payload => Self::Payload,
            SchemaColor::Footer => Self::Footer,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ScalarFormat {
    #[default]
    Dec,
    Hex,
}

/// Supported declarative field types (non-executable).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FieldKind {
    U8,
    I8,
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    F32,
    F64,
    Bytes,
    Ascii,
    Utf8,
    CString,
    Struct,
    Array,
    Switch,
}

/// Magic byte rule used for automatic schema matching.
#[derive(Debug, Clone, Deserialize)]
pub struct MagicRule {
    #[serde(default)]
    pub offset: u64,
    pub hex: String,
    #[serde(skip)]
    pub(crate) compiled: Vec<u8>,
}

/// Declarative bitfield slice inside an unsigned integer schema field.
#[derive(Debug, Clone, Deserialize)]
pub struct BitFieldSpec {
    pub name: String,
    pub offset: u8,
    pub width: u8,
    #[serde(default)]
    pub enum_values: HashMap<String, String>,
}

/// Supported checksum algorithms for bounded declarative field verification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ChecksumAlgo {
    Crc32,
    Crc32c,
    Adler32,
}

/// Bounded checksum assertion attached to a `u32` schema field.
#[derive(Debug, Clone, Deserialize)]
pub struct ChecksumVerifySpec {
    pub algo: ChecksumAlgo,
    #[serde(default)]
    pub start: Option<u64>,
    #[serde(default)]
    pub start_from: Option<String>,
    #[serde(default)]
    pub len: Option<u64>,
    #[serde(default)]
    pub len_from: Option<String>,
}

/// Single declarative field definition in a [`SchemaSpec`].
#[derive(Debug, Clone, Deserialize)]
pub struct FieldSpec {
    pub name: String,
    pub kind: FieldKind,
    #[serde(default)]
    pub endian: Option<SchemaEndian>,
    #[serde(default)]
    pub color: Option<SchemaColor>,
    #[serde(default)]
    pub format: ScalarFormat,
    #[serde(default)]
    pub enum_values: HashMap<String, String>,
    #[serde(default)]
    pub len: Option<u64>,
    #[serde(default)]
    pub len_from: Option<String>,
    #[serde(default)]
    pub len_to_eof: bool,
    #[serde(default)]
    pub trim_end: Option<u64>,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub offset_from: Option<String>,
    #[serde(default)]
    pub restore_cursor: bool,
    #[serde(default)]
    pub max_len: Option<usize>,
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
    #[serde(default)]
    pub count: Option<u64>,
    #[serde(default)]
    pub count_from: Option<String>,
    #[serde(default)]
    pub item_fields: Vec<FieldSpec>,
    #[serde(default)]
    pub switch_on: Option<String>,
    #[serde(default)]
    pub cases: HashMap<String, Vec<FieldSpec>>,
    #[serde(default)]
    pub default: Vec<FieldSpec>,
    #[serde(default)]
    pub bits: Vec<BitFieldSpec>,
    #[serde(default)]
    pub verify: Option<ChecksumVerifySpec>,
}

/// Declarative, non-Turing-complete binary format specification loaded from TOML.
#[derive(Debug, Clone, Deserialize)]
pub struct SchemaSpec {
    pub name: String,
    pub id: String,
    #[serde(default)]
    pub endian: SchemaEndian,
    #[serde(default)]
    pub magic: Option<MagicRule>,
    #[serde(default)]
    pub magics: Vec<MagicRule>,
    /// Optional fallback/scoped file extensions (e.g. `["sav", "pak"]`, case-insensitive).
    #[serde(default)]
    pub extensions: Vec<String>,
    /// When `true`, auto-detect tests this schema before built-in sniffers (e.g. for custom RIFF/ZIP containers).
    #[serde(default)]
    pub override_builtin: bool,
    #[serde(default)]
    pub fields: Vec<FieldSpec>,
}

impl SchemaSpec {
    /// Parses and validates a declarative TOML schema string.
    pub fn from_toml(toml_src: &str) -> Result<Self, SchemaError> {
        let mut spec: SchemaSpec = toml::from_str(toml_src)?;
        spec.validate()?;
        Ok(spec)
    }

    /// Loads and validates a declarative TOML schema file from disk.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, SchemaError> {
        let content = std::fs::read_to_string(path)?;
        Self::from_toml(&content)
    }

    /// Returns `true` if `source` satisfies all configured magic-byte rules.
    pub fn matches(&self, source: &dyn ByteSource) -> bool {
        let rules = self.all_magic_rules();
        if rules.is_empty() {
            return false;
        }
        for rule in rules {
            if rule.compiled.is_empty() {
                return false;
            }
            let Some(end) = rule.offset.checked_add(rule.compiled.len() as u64) else {
                return false;
            };
            if end > source.len() {
                return false;
            }
            let Ok(bytes) = source.read_vec(rule.offset, rule.compiled.len()) else {
                return false;
            };
            if bytes != rule.compiled {
                return false;
            }
        }
        true
    }

    /// Returns `true` if the schema declares at least one magic-byte rule.
    pub fn has_magic_rules(&self) -> bool {
        self.magic.is_some() || !self.magics.is_empty()
    }

    /// Returns `true` if the schema can participate in automatic detection via magic bytes or extensions.
    pub fn has_auto_detect_rules(&self) -> bool {
        self.has_magic_rules() || !self.extensions.is_empty()
    }

    /// Returns `true` if `path` has a matching extension in `self.extensions`.
    pub fn matches_extension(&self, path: Option<&Path>) -> bool {
        if self.extensions.is_empty() {
            return false;
        }
        let Some(ext) = path
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str())
            .map(|e| e.trim_start_matches('.').to_ascii_lowercase())
            .filter(|e| !e.is_empty())
        else {
            return false;
        };
        self.extensions.iter().any(|candidate| candidate == &ext)
    }

    /// Matches `source` + optional `path` using magic rules and/or file extension rules.
    pub fn matches_with_path(&self, source: &dyn ByteSource, path: Option<&Path>) -> bool {
        let has_magic = self.has_magic_rules();
        let has_ext = !self.extensions.is_empty();
        match (has_magic, has_ext) {
            (true, true) => self.matches(source) && self.matches_extension(path),
            (true, false) => self.matches(source),
            (false, true) => self.matches_extension(path),
            (false, false) => false,
        }
    }

    /// Human-readable summary of auto-detect rules configured on this schema.
    pub fn auto_detect_summary(&self) -> String {
        let mut parts = Vec::new();
        let rules = self.all_magic_rules();
        if let Some(first) = rules.first() {
            let len = first.compiled.len();
            if rules.len() > 1 {
                parts.push(format!(
                    "{} magics (@0x{:X} {len}B+)",
                    rules.len(),
                    first.offset
                ));
            } else {
                parts.push(format!("magic @0x{:X} ({len}B)", first.offset));
            }
        }
        if !self.extensions.is_empty() {
            let exts: Vec<String> = self.extensions.iter().map(|e| format!(".{e}")).collect();
            parts.push(exts.join(", "));
        }
        if parts.is_empty() {
            parts.push("manual only".to_owned());
        }
        if self.override_builtin {
            parts.push("override".to_owned());
        }
        parts.join(" | ")
    }

    fn all_magic_rules(&self) -> Vec<&MagicRule> {
        let mut out = Vec::new();
        if let Some(m) = &self.magic {
            out.push(m);
        }
        out.extend(self.magics.iter());
        out
    }

    fn validate(&mut self) -> Result<(), SchemaError> {
        self.name = self.name.trim().to_owned();
        if self.name.is_empty() {
            return Err(SchemaError::Validation(
                "schema `name` must be non-empty".to_owned(),
            ));
        }
        self.id = self.id.trim().to_owned();
        if self.id.is_empty() {
            return Err(SchemaError::Validation(
                "schema `id` must be non-empty".to_owned(),
            ));
        }

        if let Some(m) = &mut self.magic {
            compile_magic(m)?;
        }
        for m in &mut self.magics {
            compile_magic(m)?;
        }

        for ext in &mut self.extensions {
            let normalized = ext.trim().trim_start_matches('.').to_ascii_lowercase();
            if normalized.is_empty()
                || normalized
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\'))
            {
                return Err(SchemaError::Validation(format!(
                    "invalid schema extension '{}'",
                    ext
                )));
            }
            *ext = normalized;
        }

        for field in &self.fields {
            validate_field(field, 0)?;
        }
        Ok(())
    }
}

fn compile_magic(rule: &mut MagicRule) -> Result<(), SchemaError> {
    let bytes = parse_hex_pattern(&rule.hex)
        .map_err(|e| SchemaError::Validation(format!("invalid magic hex '{}': {e}", rule.hex)))?;
    if bytes.len() > 256 {
        return Err(SchemaError::Validation(
            "magic pattern exceeds 256 bytes".to_owned(),
        ));
    }
    rule.compiled = bytes;
    Ok(())
}

fn validate_field(field: &FieldSpec, depth: usize) -> Result<(), SchemaError> {
    if depth >= MAX_SCHEMA_DEPTH {
        return Err(SchemaError::Validation(format!(
            "field '{}' exceeds maximum schema nesting depth ({MAX_SCHEMA_DEPTH})",
            field.name
        )));
    }
    if field.name.trim().is_empty() {
        return Err(SchemaError::Validation(
            "field `name` must be non-empty".to_owned(),
        ));
    }

    for key in field.enum_values.keys() {
        parse_key_i128(key).ok_or_else(|| {
            SchemaError::Validation(format!(
                "field '{}' has non-integer enum key '{key}'",
                field.name
            ))
        })?;
    }

    match field.kind {
        FieldKind::Bytes | FieldKind::Ascii | FieldKind::Utf8 => {
            if field.len.is_none() && field.len_from.is_none() && !field.len_to_eof {
                return Err(SchemaError::Validation(format!(
                    "field '{}' ({:?}) requires `len`, `len_from`, or `len_to_eof = true`",
                    field.name, field.kind
                )));
            }
        }
        FieldKind::Struct => {
            for child in &field.fields {
                validate_field(child, depth + 1)?;
            }
        }
        FieldKind::Array => {
            if field.count.is_none() && field.count_from.is_none() {
                return Err(SchemaError::Validation(format!(
                    "array field '{}' requires `count` or `count_from`",
                    field.name
                )));
            }
            if field.item_fields.is_empty() {
                return Err(SchemaError::Validation(format!(
                    "array field '{}' must declare non-empty `item_fields`",
                    field.name
                )));
            }
            for child in &field.item_fields {
                validate_field(child, depth + 1)?;
            }
        }
        FieldKind::Switch => {
            if field.switch_on.as_deref().unwrap_or("").trim().is_empty() {
                return Err(SchemaError::Validation(format!(
                    "switch field '{}' requires `switch_on`",
                    field.name
                )));
            }
            for (k, branch) in &field.cases {
                parse_key_i128(k).ok_or_else(|| {
                    SchemaError::Validation(format!(
                        "switch field '{}' has non-integer case key '{k}'",
                        field.name
                    ))
                })?;
                for child in branch {
                    validate_field(child, depth + 1)?;
                }
            }
            for child in &field.default {
                validate_field(child, depth + 1)?;
            }
        }
        _ => {}
    }

    if !field.bits.is_empty() {
        let max_bits = match field.kind {
            FieldKind::U8 => 8usize,
            FieldKind::U16 => 16,
            FieldKind::U32 => 32,
            FieldKind::U64 => 64,
            _ => {
                return Err(SchemaError::Validation(format!(
                    "field '{}' cannot define `bits` (supported on u8, u16, u32, u64 only)",
                    field.name
                )));
            }
        };
        for bf in &field.bits {
            if bf.name.trim().is_empty() {
                return Err(SchemaError::Validation(format!(
                    "bitfield in '{}' must have a non-empty `name`",
                    field.name
                )));
            }
            if bf.width == 0 || usize::from(bf.offset) + usize::from(bf.width) > max_bits {
                return Err(SchemaError::Validation(format!(
                    "bitfield '{}' in '{}' exceeds {max_bits}-bit bounds (offset={}, width={})",
                    bf.name, field.name, bf.offset, bf.width
                )));
            }
            for key in bf.enum_values.keys() {
                parse_key_i128(key).ok_or_else(|| {
                    SchemaError::Validation(format!(
                        "bitfield '{}' in '{}' has non-integer enum key '{key}'",
                        bf.name, field.name
                    ))
                })?;
            }
        }
    }

    if let Some(verify) = &field.verify {
        if field.kind != FieldKind::U32 {
            return Err(SchemaError::Validation(format!(
                "field '{}' cannot define `verify` (supported on u32 checksum fields only)",
                field.name
            )));
        }
        if verify.start.is_some() && verify.start_from.is_some() {
            return Err(SchemaError::Validation(format!(
                "field '{}' `verify` cannot specify both `start` and `start_from`",
                field.name
            )));
        }
        if verify.len.is_some() && verify.len_from.is_some() {
            return Err(SchemaError::Validation(format!(
                "field '{}' `verify` cannot specify both `len` and `len_from`",
                field.name
            )));
        }
        if verify
            .start_from
            .as_deref()
            .is_some_and(|s| s.trim().is_empty())
        {
            return Err(SchemaError::Validation(format!(
                "field '{}' `verify.start_from` must be non-empty",
                field.name
            )));
        }
        if verify
            .len_from
            .as_deref()
            .is_some_and(|s| s.trim().is_empty())
        {
            return Err(SchemaError::Validation(format!(
                "field '{}' `verify.len_from` must be non-empty",
                field.name
            )));
        }
    }

    Ok(())
}

/// Registry holding loaded declarative TOML format schemas.
///
/// Schemas registered with [`Self::register_fallback_toml`] form a fallback tier: matching
/// tries every other schema first, by magic and then by extension, before any fallback.
#[derive(Debug, Clone, Default)]
pub struct SchemaRegistry {
    schemas: Vec<Arc<SchemaSpec>>,
    /// `schemas[..primary_len]` are the primary schemas; the rest are fallbacks.
    primary_len: usize,
}

impl SchemaRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns `true` if no schemas are loaded.
    pub fn is_empty(&self) -> bool {
        self.schemas.is_empty()
    }

    /// Removes all loaded schemas from the registry.
    pub fn clear(&mut self) {
        self.schemas.clear();
        self.primary_len = 0;
    }

    /// Returns all registered schemas in match order (fallback schemas last).
    pub fn schemas(&self) -> &[Arc<SchemaSpec>] {
        &self.schemas
    }

    /// Parses, validates, and registers a TOML schema string (replacing any existing
    /// schema with the same `id`).
    pub fn register_toml(&mut self, toml_src: &str) -> Result<Arc<SchemaSpec>, SchemaError> {
        let spec = Arc::new(SchemaSpec::from_toml(toml_src)?);
        self.insert_spec(Arc::clone(&spec));
        Ok(spec)
    }

    /// Parses, validates, and registers a TOML schema string as a fallback, tried only after
    /// every non-fallback schema. Returns `Ok(None)` without registering it when a schema with
    /// the same `id` is already registered. A non-fallback schema registered later with the
    /// same `id` replaces it.
    pub fn register_fallback_toml(
        &mut self,
        toml_src: &str,
    ) -> Result<Option<Arc<SchemaSpec>>, SchemaError> {
        let spec = SchemaSpec::from_toml(toml_src)?;
        if self.schemas.iter().any(|s| s.id == spec.id) {
            return Ok(None);
        }
        let spec = Arc::new(spec);
        self.schemas.push(Arc::clone(&spec));
        Ok(Some(spec))
    }

    /// Loads and registers a `.toml` schema file.
    pub fn load_file(&mut self, path: impl AsRef<Path>) -> Result<Arc<SchemaSpec>, SchemaError> {
        let spec = Arc::new(SchemaSpec::from_file(path)?);
        self.insert_spec(Arc::clone(&spec));
        Ok(spec)
    }

    /// Loads all `*.toml` schema files in `dir` (sorted by filename).
    pub fn load_dir(&mut self, dir: impl AsRef<Path>) -> Result<usize, SchemaError> {
        let mut paths = Vec::new();
        for entry in std::fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            if path.is_file()
                && path
                    .extension()
                    .and_then(|e| e.to_str())
                    .is_some_and(|e| e.eq_ignore_ascii_case("toml"))
            {
                paths.push(path);
            }
        }
        paths.sort();
        let mut loaded = 0usize;
        for path in paths {
            self.load_file(path)?;
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Loads all valid `*.toml` schemas from `dir`, continuing past invalid files and
    /// returning `(loaded_count, error_messages)`.
    pub fn load_dir_lenient(&mut self, dir: impl AsRef<Path>) -> (usize, Vec<String>) {
        let entries = match std::fs::read_dir(dir.as_ref()) {
            Ok(rd) => rd,
            Err(err) => return (0, vec![format!("{}: {err}", dir.as_ref().display())]),
        };

        let mut paths = Vec::new();
        for entry in entries {
            match entry {
                Ok(e) => {
                    let path = e.path();
                    if path.is_file()
                        && path
                            .extension()
                            .and_then(|ext| ext.to_str())
                            .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
                    {
                        paths.push(path);
                    }
                }
                Err(err) => return (0, vec![err.to_string()]),
            }
        }
        paths.sort();

        let mut loaded = 0usize;
        let mut errors = Vec::new();
        for path in paths {
            match self.load_file(&path) {
                Ok(_) => loaded += 1,
                Err(err) => errors.push(format!("{}: {err}", path.display())),
            }
        }
        (loaded, errors)
    }

    /// Looks up a registered schema by its stable identifier.
    pub fn find_by_id(&self, id: &str) -> Option<Arc<SchemaSpec>> {
        self.schemas.iter().find(|s| s.id == id).cloned()
    }

    /// Finds the highest-priority registered schema matching `source` (and optional `path`),
    /// testing schemas with magic-byte rules before extension-only schemas, and every
    /// non-fallback schema before any fallback.
    pub fn find_matching_for_path(
        &self,
        source: &dyn ByteSource,
        path: Option<&Path>,
    ) -> Option<Arc<SchemaSpec>> {
        self.tiers().into_iter().find_map(|schemas| {
            schemas
                .iter()
                .find(|s| s.has_magic_rules() && s.matches_with_path(source, path))
                .or_else(|| {
                    schemas.iter().find(|s| {
                        !s.has_magic_rules()
                            && !s.extensions.is_empty()
                            && s.matches_extension(path)
                    })
                })
                .cloned()
        })
    }

    /// Finds the highest-priority `override_builtin = true` schema matching `source` / `path`.
    pub fn find_override_matching(
        &self,
        source: &dyn ByteSource,
        path: Option<&Path>,
    ) -> Option<Arc<SchemaSpec>> {
        self.tiers().into_iter().find_map(|schemas| {
            schemas
                .iter()
                .find(|s| {
                    s.override_builtin && s.has_magic_rules() && s.matches_with_path(source, path)
                })
                .or_else(|| {
                    schemas.iter().find(|s| {
                        s.override_builtin
                            && !s.has_magic_rules()
                            && !s.extensions.is_empty()
                            && s.matches_extension(path)
                    })
                })
                .cloned()
        })
    }

    /// Finds the first registered schema whose magic rules match `source`.
    pub fn find_matching(&self, source: &dyn ByteSource) -> Option<Arc<SchemaSpec>> {
        self.find_matching_for_path(source, None)
    }

    /// The non-fallback schemas, then the fallback schemas, each in registration order.
    fn tiers(&self) -> [&[Arc<SchemaSpec>]; 2] {
        let (primary, fallback) = self.schemas.split_at(self.primary_len);
        [primary, fallback]
    }

    fn insert_spec(&mut self, spec: Arc<SchemaSpec>) {
        match self.schemas.iter().position(|s| s.id == spec.id) {
            Some(idx) if idx < self.primary_len => self.schemas[idx] = spec,
            existing => {
                // A new schema, or one replacing a fallback, ends the non-fallback tier.
                if let Some(idx) = existing {
                    self.schemas.remove(idx);
                }
                self.schemas.insert(self.primary_len, spec);
                self.primary_len += 1;
            }
        }
    }
}

/// Generates a ready-to-edit declarative TOML schema template seeded from sample file magic/extension.
pub fn generate_starter_schema_toml(
    name: &str,
    id: &str,
    magic_offset: u64,
    magic_bytes: &[u8],
    extension: Option<&str>,
    endian: SchemaEndian,
    override_builtin: bool,
) -> String {
    let clean_name = if name.trim().is_empty() {
        "Custom Format"
    } else {
        name.trim()
    };
    let clean_id = if id.trim().is_empty() {
        "custom-format"
    } else {
        id.trim()
    };
    let endian_str = match endian {
        SchemaEndian::Little => "little",
        SchemaEndian::Big => "big",
    };

    let mut out = String::new();
    let _ = writeln!(out, "# Nybble declarative format schema");
    let _ = writeln!(out, "name = {}", quote_toml_string(clean_name));
    let _ = writeln!(out, "id = {}", quote_toml_string(clean_id));
    let _ = writeln!(out, "endian = \"{endian_str}\"");
    if override_builtin {
        let _ = writeln!(out, "override_builtin = true");
    }
    if let Some(ext) = extension
        .map(|e| e.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|e| {
            !e.is_empty()
                && !e
                    .chars()
                    .any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '\\'))
        })
    {
        let _ = writeln!(out, "extensions = [{}]", quote_toml_string(&ext));
    }

    if !magic_bytes.is_empty() {
        let hex = magic_bytes
            .iter()
            .take(16)
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ");
        out.push('\n');
        let _ = writeln!(out, "[[magics]]");
        let _ = writeln!(out, "offset = {magic_offset}");
        let _ = writeln!(out, "hex = \"{hex}\"");
        out.push('\n');
        let _ = writeln!(out, "[[fields]]");
        let _ = writeln!(out, "name = \"Magic\"");
        let _ = writeln!(out, "kind = \"bytes\"");
        let _ = writeln!(out, "len = {}", magic_bytes.len().min(16));
        if magic_offset != 0 {
            let _ = writeln!(out, "offset = {magic_offset}");
        }
        let _ = writeln!(out, "color = \"signature\"");
    }

    out.push('\n');
    let _ = writeln!(out, "[[fields]]");
    let _ = writeln!(out, "name = \"Payload\"");
    let _ = writeln!(out, "kind = \"bytes\"");
    let _ = writeln!(out, "len_to_eof = true");
    let _ = writeln!(out, "color = \"payload\"");
    out
}

fn quote_toml_string(raw: &str) -> String {
    let mut escaped = String::with_capacity(raw.len() + 2);
    escaped.push('"');
    for ch in raw.chars() {
        match ch {
            '\\' => escaped.push_str("\\\\"),
            '"' => escaped.push_str("\\\""),
            '\n' | '\r' => escaped.push(' '),
            '\t' => escaped.push_str("\\t"),
            c if c.is_control() => {
                let _ = write!(escaped, "\\u{:04X}", c as u32);
            }
            c => escaped.push(c),
        }
    }
    escaped.push('"');
    escaped
}

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    schema: &SchemaSpec,
    ids: &mut IdGen,
    limits: &ParseLimits,
) -> Vec<StructureNode> {
    let mut vars = HashMap::new();
    let mut cursor = 0u64;
    let mut budget = MAX_EVAL_STEPS;
    eval_fields(
        source,
        &schema.fields,
        schema.endian,
        &mut cursor,
        &mut vars,
        ids,
        limits,
        0,
        &mut budget,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn expand_array(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    start_offset: u64,
    count: u64,
    default_endian: SchemaEndian,
    item_fields: &[FieldSpec],
    base_vars: &HashMap<String, i128>,
    depth: usize,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let max_items = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(limits.max_nodes_per_expand);
    let mut cursor = start_offset;
    let mut budget = MAX_EVAL_STEPS;
    let mut out = Vec::with_capacity(max_items);

    for idx in 0..max_items {
        if cursor >= file_len || budget == 0 {
            break;
        }
        let item_start = cursor;
        let mut item_vars = base_vars.clone();
        let children = eval_fields(
            source,
            item_fields,
            default_endian,
            &mut cursor,
            &mut item_vars,
            ids,
            limits,
            depth + 1,
            &mut budget,
        );
        let item_len = cursor.saturating_sub(item_start);
        if item_len == 0 && children.is_empty() {
            break;
        }
        let mut node = StructureNode::leaf(
            ids,
            format!("Item #{idx}"),
            format!("{item_len} B"),
            item_start,
            item_len,
            ColorTag::Table,
            depth,
        );
        if !children.is_empty() && depth < limits.max_depth {
            node.children = children;
            node.has_children = true;
            node.children_loaded = true;
        }
        out.push(node);
        if cursor <= item_start {
            break;
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn eval_fields(
    source: &dyn ByteSource,
    fields: &[FieldSpec],
    default_endian: SchemaEndian,
    cursor: &mut u64,
    vars: &mut HashMap<String, i128>,
    ids: &mut IdGen,
    limits: &ParseLimits,
    depth: usize,
    budget: &mut usize,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let mut out = Vec::new();
    if depth > limits.max_depth || depth > MAX_SCHEMA_DEPTH {
        return out;
    }

    for field in fields {
        if *budget == 0 || out.len() >= limits.max_nodes_per_expand {
            break;
        }
        *budget -= 1;

        let saved_cursor = *cursor;
        if let Some(abs_off) = field.offset {
            *cursor = abs_off;
        } else if let Some(var_name) = &field.offset_from {
            let Some(&val) = vars.get(var_name) else {
                continue;
            };
            let Ok(abs_off) = u64::try_from(val) else {
                continue;
            };
            *cursor = abs_off;
        }

        if *cursor >= file_len {
            if field.restore_cursor {
                *cursor = saved_cursor;
            }
            continue;
        }

        let eff_endian = field.endian.unwrap_or(default_endian);
        let is_le = eff_endian.is_le();
        let node = match field.kind {
            FieldKind::U8 => eval_scalar(
                source,
                field,
                eff_endian,
                cursor,
                vars,
                ids,
                depth,
                1,
                |s, o| read_bytes::<1>(s, o).map(|b| b[0] as i128),
            ),
            FieldKind::I8 => eval_scalar(
                source,
                field,
                eff_endian,
                cursor,
                vars,
                ids,
                depth,
                1,
                |s, o| read_bytes::<1>(s, o).map(|b| (b[0] as i8) as i128),
            ),
            FieldKind::U16 => eval_scalar(
                source,
                field,
                eff_endian,
                cursor,
                vars,
                ids,
                depth,
                2,
                |s, o| read_u16(s, o, is_le).map(|v| v as i128),
            ),
            FieldKind::I16 => eval_scalar(
                source,
                field,
                eff_endian,
                cursor,
                vars,
                ids,
                depth,
                2,
                |s, o| read_u16(s, o, is_le).map(|v| (v as i16) as i128),
            ),
            FieldKind::U32 => eval_scalar(
                source,
                field,
                eff_endian,
                cursor,
                vars,
                ids,
                depth,
                4,
                |s, o| read_u32(s, o, is_le).map(|v| v as i128),
            ),
            FieldKind::I32 => eval_scalar(
                source,
                field,
                eff_endian,
                cursor,
                vars,
                ids,
                depth,
                4,
                |s, o| read_u32(s, o, is_le).map(|v| (v as i32) as i128),
            ),
            FieldKind::U64 => eval_scalar(
                source,
                field,
                eff_endian,
                cursor,
                vars,
                ids,
                depth,
                8,
                |s, o| read_u64(s, o, is_le).map(|v| v as i128),
            ),
            FieldKind::I64 => eval_scalar(
                source,
                field,
                eff_endian,
                cursor,
                vars,
                ids,
                depth,
                8,
                |s, o| read_u64(s, o, is_le).map(|v| (v as i64) as i128),
            ),
            FieldKind::F32 => {
                if let Some(next) = cursor.checked_add(4)
                    && next <= file_len
                    && let Some(raw) = read_u32(source, *cursor, is_le)
                {
                    let val = f32::from_bits(raw);
                    let mut node = StructureNode::leaf(
                        ids,
                        &field.name,
                        format!("{val}"),
                        *cursor,
                        4,
                        field_color(field, ColorTag::Metadata),
                        depth,
                    );
                    node.edit_hint = Some(NodeEditHint {
                        field: InspectorField::F32,
                        endian: eff_endian.to_core(),
                        seed: val.to_string(),
                    });
                    *cursor = next;
                    Some(node)
                } else {
                    None
                }
            }
            FieldKind::F64 => {
                if let Some(next) = cursor.checked_add(8)
                    && next <= file_len
                    && let Some(raw) = read_u64(source, *cursor, is_le)
                {
                    let val = f64::from_bits(raw);
                    let mut node = StructureNode::leaf(
                        ids,
                        &field.name,
                        format!("{val}"),
                        *cursor,
                        8,
                        field_color(field, ColorTag::Metadata),
                        depth,
                    );
                    node.edit_hint = Some(NodeEditHint {
                        field: InspectorField::F64,
                        endian: eff_endian.to_core(),
                        seed: val.to_string(),
                    });
                    *cursor = next;
                    Some(node)
                } else {
                    None
                }
            }
            FieldKind::Bytes | FieldKind::Ascii | FieldKind::Utf8 => {
                let Some(byte_len) = resolve_slice_len(field, *cursor, file_len, vars) else {
                    if field.restore_cursor {
                        *cursor = saved_cursor;
                    }
                    continue;
                };
                let avail = byte_len.min(file_len - *cursor);
                let preview_cap = field.max_len.unwrap_or(256).min(1024);
                let preview = if avail > 0 {
                    read_vec_bounded(source, *cursor, avail.min(preview_cap as u64) as usize)
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                let full_for_edit = if matches!(field.kind, FieldKind::Ascii | FieldKind::Utf8)
                    && avail > 0
                    && avail <= 256
                {
                    if preview.len() as u64 == avail {
                        Some(preview.clone())
                    } else {
                        read_vec_bounded(source, *cursor, avail as usize)
                    }
                } else {
                    None
                };
                let (summary, edit_seed) = match field.kind {
                    FieldKind::Ascii => {
                        let s = format_ascii_fixed(&preview);
                        let seed = full_for_edit
                            .as_deref()
                            .and_then(|bytes| lossless_fixed_string_seed(bytes, true));
                        (format!("\"{s}\" ({avail} B)"), seed)
                    }
                    FieldKind::Utf8 => {
                        let s = String::from_utf8_lossy(&preview).into_owned();
                        let seed = full_for_edit
                            .as_deref()
                            .and_then(|bytes| lossless_fixed_string_seed(bytes, false));
                        (format!("\"{s}\" ({avail} B)"), seed)
                    }
                    _ => (format!("{avail} B"), None),
                };
                let default_col = if field.len_to_eof {
                    ColorTag::Payload
                } else {
                    ColorTag::Metadata
                };
                let mut node = StructureNode::leaf(
                    ids,
                    &field.name,
                    summary,
                    *cursor,
                    avail,
                    field_color(field, default_col),
                    depth,
                );
                if let Some(seed) = edit_seed {
                    node.edit_hint = Some(NodeEditHint {
                        field: InspectorField::Utf8,
                        endian: eff_endian.to_core(),
                        seed,
                    });
                }
                *cursor = cursor.saturating_add(avail);
                Some(node)
            }
            FieldKind::CString => {
                let max_l = field.max_len.unwrap_or(256).clamp(1, 4096);
                let raw = read_vec_bounded(source, *cursor, max_l).unwrap_or_default();
                let nul_pos = raw.iter().position(|&b| b == 0);
                let actual_len = nul_pos.map(|p| p + 1).unwrap_or(raw.len()) as u64;
                let text = String::from_utf8_lossy(&raw[..nul_pos.unwrap_or(raw.len())]);
                let node = StructureNode::leaf(
                    ids,
                    &field.name,
                    format!("\"{text}\" ({actual_len} B)"),
                    *cursor,
                    actual_len,
                    field_color(field, ColorTag::Metadata),
                    depth,
                );
                *cursor = cursor.saturating_add(actual_len);
                Some(node)
            }
            FieldKind::Struct => {
                let start = *cursor;
                let children = eval_fields(
                    source,
                    &field.fields,
                    eff_endian,
                    cursor,
                    vars,
                    ids,
                    limits,
                    depth + 1,
                    budget,
                );
                let len = cursor.saturating_sub(start);
                let mut node = StructureNode::leaf(
                    ids,
                    &field.name,
                    format!("{} fields, {len} B", children.len()),
                    start,
                    len,
                    field_color(field, ColorTag::Header),
                    depth,
                );
                if !children.is_empty() {
                    node.children = children;
                    node.has_children = true;
                    node.children_loaded = true;
                }
                Some(node)
            }
            FieldKind::Array => {
                let count = if let Some(c) = field.count {
                    c
                } else if let Some(var_name) = &field.count_from {
                    vars.get(var_name)
                        .and_then(|&v| u64::try_from(v).ok())
                        .unwrap_or(0)
                } else {
                    0
                };
                if count > 0 {
                    let (span_len, advance) =
                        match fixed_fields_width(&field.item_fields, depth + 1) {
                            Some(0) => (0, 0),
                            Some(stride) => {
                                let avail = count.saturating_mul(stride).min(file_len - *cursor);
                                (avail, avail)
                            }
                            None => (file_len - *cursor, 0),
                        };
                    let node = StructureNode::lazy(
                        ids,
                        &field.name,
                        format!("{count} items"),
                        *cursor,
                        span_len,
                        field_color(field, ColorTag::Table),
                        depth,
                        ExpandToken::SchemaArray {
                            offset: *cursor,
                            count,
                            default_endian: eff_endian,
                            item_fields: Arc::from(field.item_fields.clone()),
                            vars: Arc::new(vars.clone()),
                        },
                    );
                    *cursor = cursor.saturating_add(advance);
                    Some(node)
                } else {
                    None
                }
            }
            FieldKind::Switch => {
                let disc = field
                    .switch_on
                    .as_deref()
                    .and_then(|k| vars.get(k))
                    .copied();
                let selected_branch = disc
                    .and_then(|val| {
                        field.cases.iter().find_map(|(k, v)| {
                            (parse_key_i128(k) == Some(val)).then_some(v.as_slice())
                        })
                    })
                    .unwrap_or(field.default.as_slice());

                let start = *cursor;
                let children = eval_fields(
                    source,
                    selected_branch,
                    eff_endian,
                    cursor,
                    vars,
                    ids,
                    limits,
                    depth + 1,
                    budget,
                );
                let len = cursor.saturating_sub(start);
                let label = match disc {
                    Some(v) => format!("case {v} ({len} B)"),
                    None => format!("default ({len} B)"),
                };
                let mut node = StructureNode::leaf(
                    ids,
                    &field.name,
                    label,
                    start,
                    len,
                    field_color(field, ColorTag::Directory),
                    depth,
                );
                if !children.is_empty() {
                    node.children = children;
                    node.has_children = true;
                    node.children_loaded = true;
                }
                Some(node)
            }
        };

        if let Some(n) = node {
            out.push(n);
        }
        if field.restore_cursor {
            *cursor = saved_cursor;
        }
    }

    out
}

#[allow(clippy::too_many_arguments)]
fn eval_scalar<F>(
    source: &dyn ByteSource,
    field: &FieldSpec,
    eff_endian: SchemaEndian,
    cursor: &mut u64,
    vars: &mut HashMap<String, i128>,
    ids: &mut IdGen,
    depth: usize,
    width: u64,
    read_fn: F,
) -> Option<StructureNode>
where
    F: FnOnce(&dyn ByteSource, u64) -> Option<i128>,
{
    let field_offset = *cursor;
    let next = field_offset.checked_add(width)?;
    if next > source.len() {
        return None;
    }
    let val = read_fn(source, field_offset)?;
    vars.insert(field.name.clone(), val);

    let mut formatted = if let Some(label) = field
        .enum_values
        .iter()
        .find_map(|(k, v)| (parse_key_i128(k) == Some(val)).then_some(v.as_str()))
    {
        format!("{label} ({val})")
    } else if field.format == ScalarFormat::Hex {
        if val >= 0 {
            format!("0x{val:X}")
        } else {
            format!("{val}")
        }
    } else {
        format!("{val}")
    };

    let mut repair_bytes = None;
    if field.kind == FieldKind::U32
        && let Some(verify) = &field.verify
    {
        let range_start = match (verify.start, verify.start_from.as_deref()) {
            (Some(s), _) => Some(s),
            (None, Some(k)) => vars.get(k).and_then(|&v| u64::try_from(v).ok()),
            (None, None) => Some(0),
        };
        let range_len = match (range_start, verify.len, verify.len_from.as_deref()) {
            (Some(_), Some(l), _) => Some(l),
            (Some(_), None, Some(k)) => vars.get(k).and_then(|&v| u64::try_from(v).ok()),
            (Some(rs), None, None) => field_offset.checked_sub(rs),
            (None, _, _) => None,
        };

        if let (Some(rs), Some(rl)) = (range_start, range_len)
            && let Some(expected) = compute_schema_checksum(source, rs, rl, verify.algo)
        {
            let actual = val as u32;
            if actual == expected {
                formatted.push_str(" [OK]");
            } else {
                formatted.push_str(&format!(" [MISMATCH expected 0x{expected:08X}]"));
                repair_bytes = Some(if eff_endian.is_le() {
                    expected.to_le_bytes().to_vec()
                } else {
                    expected.to_be_bytes().to_vec()
                });
            }
        } else {
            formatted.push_str(" [UNVERIFIED]");
        }
    }

    let mut node = StructureNode::leaf(
        ids,
        &field.name,
        formatted,
        field_offset,
        width,
        field_color(field, ColorTag::Metadata),
        depth,
    );
    node.repair_bytes = repair_bytes;
    if let Some(ins_field) = schema_kind_to_inspector(field.kind) {
        let seed = if field.format == ScalarFormat::Hex && val >= 0 {
            format!("0x{val:X}")
        } else {
            val.to_string()
        };
        node.edit_hint = Some(NodeEditHint {
            field: ins_field,
            endian: eff_endian.to_core(),
            seed,
        });
    }

    if !field.bits.is_empty() {
        let raw_u64 = val as u64;
        for bf in &field.bits {
            let mask = if bf.width >= 64 {
                u64::MAX
            } else {
                (1u64 << bf.width) - 1
            };
            let bf_val = (raw_u64 >> bf.offset) & mask;
            let bit_title = if bf.width == 1 {
                format!("{} [{}]", bf.name, bf.offset)
            } else {
                format!("{} [{}:{}]", bf.name, bf.offset + bf.width - 1, bf.offset)
            };
            let bf_summary = if let Some(label) = bf.enum_values.iter().find_map(|(k, v)| {
                (parse_key_i128(k) == Some(i128::from(bf_val))).then_some(v.as_str())
            }) {
                format!("{label} ({bf_val})")
            } else {
                format!("{bf_val}")
            };
            node.children.push(StructureNode::leaf(
                ids,
                bit_title,
                bf_summary,
                field_offset,
                width,
                field_color(field, ColorTag::Metadata),
                depth + 1,
            ));
        }
        node.has_children = true;
        node.children_loaded = true;
    }

    *cursor = next;
    Some(node)
}

fn schema_kind_to_inspector(kind: FieldKind) -> Option<InspectorField> {
    match kind {
        FieldKind::U8 => Some(InspectorField::U8),
        FieldKind::I8 => Some(InspectorField::I8),
        FieldKind::U16 => Some(InspectorField::U16),
        FieldKind::I16 => Some(InspectorField::I16),
        FieldKind::U32 => Some(InspectorField::U32),
        FieldKind::I32 => Some(InspectorField::I32),
        FieldKind::U64 => Some(InspectorField::U64),
        FieldKind::I64 => Some(InspectorField::I64),
        _ => None,
    }
}

fn compute_schema_checksum(
    source: &dyn ByteSource,
    start: u64,
    len: u64,
    algo: ChecksumAlgo,
) -> Option<u32> {
    let total = source.len();
    let end = start.checked_add(len)?;
    if end > total || len > MAX_VERIFY_BYTES {
        return None;
    }
    let cancel = AtomicBool::new(false);
    match algo {
        ChecksumAlgo::Crc32 => {
            if start == 0 && len == total {
                crc32_source(source, &cancel).ok()
            } else {
                nybble_core::compute_custom_crc(source, start, len, CrcParams::CRC32_IEEE, &cancel)
                    .ok()
                    .map(|v| v as u32)
            }
        }
        ChecksumAlgo::Crc32c => {
            nybble_core::compute_custom_crc(source, start, len, CrcParams::CRC32C, &cancel)
                .ok()
                .map(|v| v as u32)
        }
        ChecksumAlgo::Adler32 => {
            let mut hasher = Adler32::new();
            let mut pos = start;
            let mut buf = vec![0u8; (len as usize).clamp(1, 256 * 1024)];
            while pos < end {
                let want = ((end - pos) as usize).min(buf.len());
                let n = source.read_at(pos, &mut buf[..want]).ok()?;
                if n == 0 {
                    break;
                }
                hasher.update(&buf[..n]);
                pos += n as u64;
            }
            Some(hasher.finalize())
        }
    }
}

fn fixed_fields_width(fields: &[FieldSpec], depth: usize) -> Option<u64> {
    if depth > MAX_SCHEMA_DEPTH {
        return None;
    }
    let mut total = 0u64;
    for field in fields {
        if field.restore_cursor {
            continue;
        }
        if field.offset.is_some() || field.offset_from.is_some() {
            return None;
        }
        let w = match field.kind {
            FieldKind::U8 | FieldKind::I8 => 1,
            FieldKind::U16 | FieldKind::I16 => 2,
            FieldKind::U32 | FieldKind::I32 | FieldKind::F32 => 4,
            FieldKind::U64 | FieldKind::I64 | FieldKind::F64 => 8,
            FieldKind::Bytes | FieldKind::Ascii | FieldKind::Utf8 => {
                if !field.len_to_eof && field.len_from.is_none() {
                    field.len?
                } else {
                    return None;
                }
            }
            FieldKind::Struct => fixed_fields_width(&field.fields, depth + 1)?,
            FieldKind::Array => {
                let c = field.count?;
                let item_w = fixed_fields_width(&field.item_fields, depth + 1)?;
                c.checked_mul(item_w)?
            }
            FieldKind::CString | FieldKind::Switch => return None,
        };
        total = total.checked_add(w)?;
    }
    Some(total)
}

fn resolve_slice_len(
    field: &FieldSpec,
    cursor: u64,
    file_len: u64,
    vars: &HashMap<String, i128>,
) -> Option<u64> {
    if field.len_to_eof {
        let trim = field.trim_end.unwrap_or(0);
        let end = file_len.saturating_sub(trim);
        return Some(end.saturating_sub(cursor));
    }
    if let Some(l) = field.len {
        return Some(l);
    }
    if let Some(var_name) = &field.len_from {
        return vars.get(var_name).and_then(|&v| u64::try_from(v).ok());
    }
    None
}

fn field_color(field: &FieldSpec, default: ColorTag) -> ColorTag {
    field.color.map(ColorTag::from).unwrap_or(default)
}

fn parse_key_i128(raw: &str) -> Option<i128> {
    let trimmed = raw.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        i128::from_str_radix(hex, 16).ok()
    } else {
        trimmed.parse::<i128>().ok()
    }
}

fn lossless_fixed_string_seed(full: &[u8], ascii_only: bool) -> Option<String> {
    let nul_pos = full.iter().position(|&b| b == 0).unwrap_or(full.len());
    if full[nul_pos..].iter().any(|&b| b != 0) {
        return None;
    }
    let trimmed = &full[..nul_pos];
    if ascii_only {
        if !trimmed.iter().all(|b| (0x20..=0x7E).contains(b)) {
            return None;
        }
        String::from_utf8(trimmed.to_vec()).ok()
    } else {
        std::str::from_utf8(trimmed).ok().map(str::to_owned)
    }
}
