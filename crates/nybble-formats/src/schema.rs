use std::collections::{BTreeMap, HashMap};
use std::fmt::Write as _;
use std::hash::{BuildHasher, BuildHasherDefault, Hash, Hasher, RandomState};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, OnceLock};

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
/// Field evaluations one parse or array expansion may spend (see [`EvalBudget`]).
pub(crate) const MAX_EVAL_STEPS: usize = 4096;
const MAX_VERIFY_BYTES: u64 = 16 * 1024 * 1024;
/// Bytes all `verify` checksums of one evaluation may hash together (see [`EvalBudget`]).
const MAX_VERIFY_TOTAL_BYTES: u64 = 64 * 1024 * 1024;
/// Field evaluations one evaluation may spend measuring variable-width arrays (see [`EvalBudget`]).
const MAX_MEASURE_STEPS: usize = 4 * MAX_EVAL_STEPS;
/// Bitfield nodes one evaluation may build (see [`EvalBudget`]): 16 for each of 1,024 fields, as
/// many as one expansion shows side by side.
const MAX_BITFIELD_NODES: usize = 4 * MAX_EVAL_STEPS;
/// Checked `verify` fields one evaluation may look at to tell whether a checksum closes a loop
/// (see [`CheckedSums`]).
const MAX_CHECKED_SUM_VISITS: usize = 1 << 20;
/// Largest schema file [`SchemaSpec::from_file`] reads; stays above the `.ksy` importer's output cap.
const MAX_SCHEMA_FILE_BYTES: u64 = 8 * 1024 * 1024;
/// Largest total of the schema files one [`SchemaRegistry::load_dir`] or
/// [`SchemaRegistry::load_dir_lenient`] call reads. A registered schema costs memory for as long as
/// the registry holds it, so however many files a directory holds, loading it costs no more than
/// two files of the largest size; files past the total are refused (and reported) unread.
const MAX_SCHEMA_DIR_BYTES: u64 = 2 * MAX_SCHEMA_FILE_BYTES;
/// Longest field or bitfield name, variable reference (`len_from`, `offset_from`, ...) or
/// `enum_values` / `cases` key. Names are copied into every node and references are looked up on
/// every evaluation, so their length must not scale what one evaluation costs.
pub(crate) const MAX_NAME_BYTES: usize = 256;
/// Longest `enum_values` label: labels are copied into the summary of every value they name.
pub(crate) const MAX_LABEL_BYTES: usize = 1024;
/// Longest schema `name`, shown as the format of every file the schema matches. Room for a name
/// made from any file name, as starter schemas are.
pub(crate) const MAX_SCHEMA_NAME_BYTES: usize = 1024;
/// Longest schema `id`, which is looked up and saved under as a file name.
pub(crate) const MAX_SCHEMA_ID_BYTES: usize = 256;
/// Longest `hex` text of a magic rule, room for its at most 256 bytes written as `0xFF, ` each.
const MAX_MAGIC_HEX_BYTES: usize = 2048;
/// Most `extensions` one schema may declare.
pub(crate) const MAX_EXTENSIONS: usize = 32;
/// Longest schema extension, without its leading dot: no file name is longer on common file
/// systems, so a longer one could never match.
pub(crate) const MAX_EXTENSION_BYTES: usize = 255;
/// Most `bits` one field may declare: each one is a node of every evaluation of the field that
/// shows its bitfields (see [`EvalBudget`]).
const MAX_BITFIELDS: usize = 64;

/// Errors produced when loading or validating declarative `.toml` format schemas.
#[derive(Debug, Error)]
pub enum SchemaError {
    /// Underlying filesystem error.
    #[error("schema I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// TOML syntax or deserialization error, rendered with the line and column it was found at.
    /// It quotes at most 200 characters of the line, and of each end of a long message.
    #[error("schema TOML parse error: {0}")]
    Toml(String),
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
    #[serde(skip)]
    enum_index: KeyIndex,
}

impl BitFieldSpec {
    /// The `enum_values` label for `val`.
    fn enum_label(&self, val: i128) -> Option<&str> {
        self.enum_index
            .get(&self.enum_values, val)
            .map(String::as_str)
    }
}

/// Lookup by value into a schema map keyed by integer strings (`enum_values`, `cases`), built on
/// first use so that evaluating a field costs the same however many keys it declares.
#[derive(Clone, Default)]
struct KeyIndex(OnceLock<HashMap<i128, Box<str>>>);

impl std::fmt::Debug for KeyIndex {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyIndex")
    }
}

impl KeyIndex {
    /// The entry of `map`, the map this index belongs to, whose key parses to `val`.
    fn get<'m, V>(&self, map: &'m HashMap<String, V>, val: i128) -> Option<&'m V> {
        if map.is_empty() {
            return None;
        }
        let index = self.0.get_or_init(|| {
            let mut index = HashMap::with_capacity(map.len());
            for key in map.keys() {
                if let Some(parsed) = parse_key_i128(key) {
                    // One value spelled several ways: the first key in iteration order wins, as it
                    // did when every evaluation searched the keys in turn.
                    index
                        .entry(parsed)
                        .or_insert_with(|| Box::from(key.as_str()));
                }
            }
            index
        });
        index.get(&val).and_then(|key| map.get(&**key))
    }
}

/// Facts about a [`FieldSpec`] that follow from the schema alone, worked out on first use.
///
/// A field holds them behind a pointer that is only allocated once the field is evaluated, so
/// fields that never are (most of a large schema, in any one parse) cost no more than that pointer.
#[derive(Debug, Clone, Default)]
struct FieldLookups {
    enum_labels: KeyIndex,
    cases: KeyIndex,
    item_width: OnceLock<Option<u64>>,
    var_keys: OnceLock<FieldVarKeys>,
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
    /// Shared so every lazy array node can reference the item layout without copying it.
    #[serde(default, deserialize_with = "deserialize_shared_fields")]
    pub item_fields: Arc<[FieldSpec]>,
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
    /// Kept with the field so evaluating it costs the same however large the schema is.
    #[serde(skip)]
    lookups: OnceLock<Box<FieldLookups>>,
}

impl FieldSpec {
    /// This field's [`FieldLookups`], allocated on first use.
    fn lookups(&self) -> &FieldLookups {
        self.lookups.get_or_init(Box::default)
    }

    /// The `enum_values` label for `val`.
    fn enum_label(&self, val: i128) -> Option<&str> {
        self.lookups()
            .enum_labels
            .get(&self.enum_values, val)
            .map(String::as_str)
    }

    /// The `cases` branch for `val`.
    fn case_branch(&self, val: i128) -> Option<&[FieldSpec]> {
        self.lookups()
            .cases
            .get(&self.cases, val)
            .map(Vec::as_slice)
    }

    /// `true` if this field needs a variable that is not defined to find its place, size or fields.
    fn lacks_variable(&self, vars: &VarScope) -> bool {
        let keys = self.var_keys();
        let needed = [
            &keys.offset_from,
            &keys.len_from,
            &keys.count_from,
            &keys.switch_on,
        ];
        needed
            .into_iter()
            .flatten()
            .any(|key| vars.get(key).is_none())
    }

    /// How many items this array has.
    fn item_count(&self, vars: &VarScope) -> u64 {
        match (self.count, &self.var_keys().count_from) {
            (Some(count), _) => count,
            (None, Some(key)) => vars
                .get(key)
                .and_then(|v| u64::try_from(v).ok())
                .unwrap_or(0),
            (None, None) => 0,
        }
    }

    /// The value this switch depends on, and the fields it reads for that value.
    fn selected_branch(&self, vars: &VarScope) -> (Option<i128>, &[FieldSpec]) {
        let val = (self.var_keys().switch_on.as_ref()).and_then(|key| vars.get(key));
        let branch = val.and_then(|val| self.case_branch(val));
        (val, branch.unwrap_or(&self.default))
    }

    /// Bytes each item of this array spans wherever it is placed, if that does not depend on the
    /// data. Depth counts from the array (see `measure_array_len`), so items deep in the displayed
    /// tree still get their fixed width.
    fn item_width(&self) -> Option<u64> {
        *self
            .lookups()
            .item_width
            .get_or_init(|| fixed_fields_width(&self.item_fields, 1))
    }

    /// The variables this field sets and reads, hashed once.
    fn var_keys(&self) -> &FieldVarKeys {
        self.lookups().var_keys.get_or_init(|| {
            let key = |name: &Option<String>| name.as_deref().map(VarKey::new);
            let verify = self.verify.as_ref();
            FieldVarKeys {
                name: VarKey::new(&self.name),
                offset_from: key(&self.offset_from),
                len_from: key(&self.len_from),
                count_from: key(&self.count_from),
                switch_on: key(&self.switch_on),
                verify_start_from: verify.and_then(|v| key(&v.start_from)),
                verify_len_from: verify.and_then(|v| key(&v.len_from)),
            }
        })
    }
}

fn deserialize_shared_fields<'de, D>(deserializer: D) -> Result<Arc<[FieldSpec]>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Vec::<FieldSpec>::deserialize(deserializer).map(Arc::from)
}

/// Declarative, non-Turing-complete binary format specification loaded from TOML.
#[derive(Debug, Clone, Deserialize)]
pub struct SchemaSpec {
    /// Display name, at most 1 KiB once trimmed.
    pub name: String,
    /// Stable identifier, at most 256 bytes once trimmed.
    pub id: String,
    #[serde(default)]
    pub endian: SchemaEndian,
    #[serde(default)]
    pub magic: Option<MagicRule>,
    #[serde(default)]
    pub magics: Vec<MagicRule>,
    /// Optional fallback/scoped file extensions (e.g. `["sav", "pak"]`, case-insensitive), at most
    /// 32 of at most 255 bytes each.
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
        let mut spec: SchemaSpec = toml::from_str(toml_src)
            .map_err(|err| SchemaError::Toml(toml_error_text(toml_src, &err)))?;
        spec.validate()?;
        Ok(spec)
    }

    /// Loads and validates a declarative TOML schema file from disk.
    ///
    /// Files larger than 8 MiB are rejected before they are read in full or parsed.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, SchemaError> {
        Self::from_file_with_source(path).map(|(spec, _)| spec)
    }

    /// Like [`Self::from_file`], and also returns the TOML text the schema was parsed from, so
    /// callers that keep or copy the file use exactly the bytes that were validated (read once,
    /// under the same size limit).
    pub fn from_file_with_source(path: impl AsRef<Path>) -> Result<(Self, String), SchemaError> {
        let content = read_schema_file(path.as_ref(), MAX_SCHEMA_FILE_BYTES)?;
        let spec = Self::from_toml(&content)?;
        Ok((spec, content))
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
        check_len("schema", "`name`", &self.name, MAX_SCHEMA_NAME_BYTES)?;
        self.id = self.id.trim().to_owned();
        if self.id.is_empty() {
            return Err(SchemaError::Validation(
                "schema `id` must be non-empty".to_owned(),
            ));
        }
        check_len("schema", "`id`", &self.id, MAX_SCHEMA_ID_BYTES)?;

        if let Some(m) = &mut self.magic {
            compile_magic(m)?;
        }
        for m in &mut self.magics {
            compile_magic(m)?;
        }

        if self.extensions.len() > MAX_EXTENSIONS {
            return Err(SchemaError::Validation(format!(
                "schema declares {} extensions (at most {MAX_EXTENSIONS})",
                self.extensions.len()
            )));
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
                    error_excerpt(ext)
                )));
            }
            check_len("schema", "extension", &normalized, MAX_EXTENSION_BYTES)?;
            *ext = normalized;
        }

        for field in &self.fields {
            validate_field(field, 0)?;
        }
        check_static_verify_ranges(&self.fields, Some(0), 0)?;
        Ok(())
    }
}

/// Rejects `verify` ranges that cover their own checksum field wherever its position is fixed:
/// repairing such a field changes the bytes it is checked against, so it can never converge.
/// Positions and ranges that depend on the data are caught when parsing instead.
fn check_static_verify_ranges(
    fields: &[FieldSpec],
    mut cursor: Option<u64>,
    depth: usize,
) -> Result<Option<u64>, SchemaError> {
    if depth > MAX_SCHEMA_DEPTH {
        return Ok(None);
    }
    for field in fields {
        let pos = match (field.offset, &field.offset_from) {
            (Some(abs), _) => Some(abs),
            (None, Some(_)) => None,
            (None, None) => cursor,
        };
        if let (Some(pos), Some(verify)) = (pos, &field.verify)
            && verify.start_from.is_none()
            && let Some(len) = verify.len
        {
            let start = verify.start.unwrap_or(0);
            if verify_range_covers(start, len, pos, 4) {
                return Err(SchemaError::Validation(format!(
                    "field '{}' `verify` range {start}..{} covers the checksum field itself (offset {pos})",
                    field.name,
                    start.saturating_add(len)
                )));
            }
        }
        let end = match field.kind {
            FieldKind::Struct => check_static_verify_ranges(&field.fields, pos, depth + 1)?,
            FieldKind::Switch => {
                for branch in field.cases.values().chain([&field.default]) {
                    check_static_verify_ranges(branch, pos, depth + 1)?;
                }
                None
            }
            _ => pos
                .zip(fixed_field_width(field, depth))
                .and_then(|(pos, width)| pos.checked_add(width)),
        };
        if !field.restore_cursor {
            cursor = end;
        }
    }
    Ok(cursor)
}

fn schema_file_too_large(cap: u64) -> SchemaError {
    SchemaError::Validation(format!(
        "schema file exceeds the {} MiB size limit",
        cap / (1024 * 1024)
    ))
}

/// Reads the rest of `file` as UTF-8, or `None` if it holds more than `limit` bytes, reading at
/// most `limit + 1` of them. Adds the bytes it read to `read`, whether or not it then fails.
fn read_utf8_at_most(
    file: std::fs::File,
    limit: u64,
    read: &mut u64,
) -> Result<Option<String>, SchemaError> {
    use std::io::Read as _;

    let mut bytes = Vec::new();
    let result = file.take(limit.saturating_add(1)).read_to_end(&mut bytes);
    *read = read.saturating_add(bytes.len() as u64);
    result?;
    if bytes.len() as u64 > limit {
        return Ok(None);
    }
    String::from_utf8(bytes).map(Some).map_err(|_| {
        SchemaError::Io(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "stream did not contain valid UTF-8",
        ))
    })
}

/// Reads a schema file as UTF-8, refusing files larger than `cap` bytes without reading them in full.
fn read_schema_file(path: &Path, cap: u64) -> Result<String, SchemaError> {
    let file = std::fs::File::open(path)?;
    if file.metadata()?.len() > cap {
        return Err(schema_file_too_large(cap));
    }
    // `metadata` can under-report (pipes, files growing underneath us), so bound the read too.
    read_utf8_at_most(file, cap, &mut 0)?.ok_or_else(|| schema_file_too_large(cap))
}

/// Reads one schema file of a directory load that may read `left` more bytes (of `total`), and takes
/// the bytes it reads from `left`, whether or not the file then loads. A file that does not fit is
/// refused without reading it.
fn read_dir_schema_file(path: &Path, left: &mut u64, total: u64) -> Result<String, SchemaError> {
    let over_total = || {
        SchemaError::Validation(format!(
            "schema files in one directory exceed the {} MiB total size limit",
            total / (1024 * 1024)
        ))
    };
    let file = std::fs::File::open(path)?;
    let size = file.metadata()?.len();
    if size > MAX_SCHEMA_FILE_BYTES {
        return Err(schema_file_too_large(MAX_SCHEMA_FILE_BYTES));
    }
    if size > *left {
        return Err(over_total());
    }
    // The file can have grown since `metadata`, so the read stops just past what is left too.
    let limit = (*left).min(MAX_SCHEMA_FILE_BYTES);
    let mut read = 0;
    let content = read_utf8_at_most(file, limit, &mut read);
    *left = left.saturating_sub(read);
    match content? {
        Some(content) => Ok(content),
        None if limit == MAX_SCHEMA_FILE_BYTES => Err(schema_file_too_large(limit)),
        None => Err(over_total()),
    }
}

fn compile_magic(rule: &mut MagicRule) -> Result<(), SchemaError> {
    check_len("magic", "`hex`", &rule.hex, MAX_MAGIC_HEX_BYTES)?;
    let bytes = parse_hex_pattern(&rule.hex).map_err(|e| {
        SchemaError::Validation(format!(
            "invalid magic hex '{}': {e}",
            error_excerpt(&rule.hex)
        ))
    })?;
    if bytes.len() > 256 {
        return Err(SchemaError::Validation(
            "magic pattern exceeds 256 bytes".to_owned(),
        ));
    }
    rule.compiled = bytes;
    Ok(())
}

/// Most characters of the offending line a TOML parse error quotes, and of each end of its message.
const MAX_ERROR_QUOTE_CHARS: usize = 200;

/// Renders `err`, found in `src`, as `toml` does, except that:
/// - it quotes at most [`MAX_ERROR_QUOTE_CHARS`] characters of the offending line, around the
///   error, and of each end of a longer message, marking what it leaves out with `...`;
/// - it counts the column and the highlight in characters, where `toml` counts bytes for an error
///   at a multibyte character and for a highlight over one.
///
/// However long the line or a value the message names, the text stays short, keeps the line and
/// column of the error, and its caret points at the character the error is at.
fn toml_error_text(src: &str, err: &toml::de::Error) -> String {
    const MAX: usize = MAX_ERROR_QUOTE_CHARS;
    let Some(span) = err.span() else {
        return cut_middle(&err.to_string(), MAX);
    };
    let (line, column) = toml_position(src, span.start);
    let line_num = line + 1;
    let content = src.split('\n').nth(line).unwrap_or("");
    let chars = content.chars().count();
    // The whole line, or `MAX` of its characters around the error.
    let first = if chars <= MAX {
        0
    } else {
        column.saturating_sub(MAX / 2).min(chars - MAX)
    };
    let shown = chars.min(MAX);
    let mut quoted = String::new();
    if first > 0 {
        quoted.push_str("...");
    }
    let lead = quoted.len();
    quoted.extend(content.chars().skip(first).take(shown));
    if first + shown < chars {
        quoted.push_str("...");
    }
    // The caret goes at most one past the quoted characters, or two for an error at the end of
    // input after a final newline, which `toml` places one past that newline.
    let caret = column.saturating_sub(first).min(shown + 1);
    // Like `toml`, which allows the highlight to go one past the line.
    let from = src.floor_char_boundary(span.start);
    let to = src.floor_char_boundary(span.end).max(from);
    let highlight = src[from..to]
        .chars()
        .take(shown.saturating_sub(caret))
        .count();
    let gutter = " ".repeat(line_num.to_string().len() + 1);
    format!(
        "TOML parse error at line {line_num}, column {}\n{gutter}|\n{line_num} | {quoted}\n\
         {gutter}|{}{}\n{}\n",
        column + 1,
        " ".repeat(lead + caret + 1),
        "^".repeat(highlight.max(1)),
        cut_middle(err.message(), MAX)
    )
}

/// The line and column (both counted from 0, the column in characters) of byte `index` of `src`,
/// worked out as `toml` does for its errors, except that `toml` gives the column in bytes when
/// `index` is at a multibyte character.
fn toml_position(src: &str, index: usize) -> (usize, usize) {
    if src.is_empty() {
        return (0, index);
    }
    let safe_index = index.min(src.len() - 1);
    let column_offset = index - safe_index;
    let bytes = src.as_bytes();
    let line_start = bytes[..safe_index]
        .iter()
        .rposition(|&b| b == b'\n')
        .map_or(0, |nl| nl + 1);
    let line = bytes[..line_start].iter().filter(|&&b| b == b'\n').count();
    let column = src[line_start..src.floor_char_boundary(safe_index)]
        .chars()
        .count();
    (line, column + column_offset)
}

/// `s` if it has at most `2 * keep` characters, else its first and last `keep` characters with
/// `...` between them.
fn cut_middle(s: &str, keep: usize) -> String {
    let chars = s.chars().count();
    if chars <= 2 * keep {
        return s.to_owned();
    }
    let head: String = s.chars().take(keep).collect();
    let tail: String = s.chars().skip(chars - keep).collect();
    format!("{head}...{tail}")
}

/// The first 32 characters of `s` (marked when cut short), for naming an over-long value in an error.
fn error_excerpt(s: &str) -> String {
    let mut chars = s.chars();
    let head: String = chars.by_ref().take(32).collect();
    if chars.next().is_some() {
        format!("{head}...")
    } else {
        head
    }
}

/// Rejects `value`, the `what` of `owner` (such as `field 'A'`), if it is longer than `max` bytes.
fn check_len(owner: &str, what: &str, value: &str, max: usize) -> Result<(), SchemaError> {
    if value.len() > max {
        return Err(SchemaError::Validation(format!(
            "{owner} {what} '{}' is longer than {max} bytes",
            error_excerpt(value)
        )));
    }
    Ok(())
}

/// Checks the key and label lengths of the `enum_values` map of `owner` (such as `field 'A'`).
fn check_enum_lengths(
    owner: &str,
    enum_values: &HashMap<String, String>,
) -> Result<(), SchemaError> {
    for (key, label) in enum_values {
        check_len(owner, "enum key", key, MAX_NAME_BYTES)?;
        check_len(owner, "enum label", label, MAX_LABEL_BYTES)?;
    }
    Ok(())
}

fn validate_field(field: &FieldSpec, depth: usize) -> Result<(), SchemaError> {
    if field.name.len() > MAX_NAME_BYTES {
        return Err(SchemaError::Validation(format!(
            "field name '{}' is longer than {MAX_NAME_BYTES} bytes",
            error_excerpt(&field.name)
        )));
    }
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
    let owner = format!("field '{}'", field.name);

    let verify = field.verify.as_ref();
    let references = [
        ("`offset_from`", field.offset_from.as_deref()),
        ("`len_from`", field.len_from.as_deref()),
        ("`count_from`", field.count_from.as_deref()),
        ("`switch_on`", field.switch_on.as_deref()),
        (
            "`verify.start_from`",
            verify.and_then(|v| v.start_from.as_deref()),
        ),
        (
            "`verify.len_from`",
            verify.and_then(|v| v.len_from.as_deref()),
        ),
    ];
    for (what, reference) in references {
        if let Some(reference) = reference {
            check_len(&owner, what, reference, MAX_NAME_BYTES)?;
        }
    }

    check_enum_lengths(&owner, &field.enum_values)?;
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
            for child in field.item_fields.iter() {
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
                check_len(&owner, "case key", k, MAX_NAME_BYTES)?;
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
        if field.bits.len() > MAX_BITFIELDS {
            return Err(SchemaError::Validation(format!(
                "field '{}' declares {} bitfields (at most {MAX_BITFIELDS})",
                field.name,
                field.bits.len()
            )));
        }
        for bf in &field.bits {
            check_len(&owner, "bitfield name", &bf.name, MAX_NAME_BYTES)?;
            check_enum_lengths(
                &format!("bitfield '{}' in '{}'", bf.name, field.name),
                &bf.enum_values,
            )?;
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
    ///
    /// Fails on the first file that does not load, or that takes the files read past 16 MiB in all.
    pub fn load_dir(&mut self, dir: impl AsRef<Path>) -> Result<usize, SchemaError> {
        self.load_dir_within(dir.as_ref(), MAX_SCHEMA_DIR_BYTES)
    }

    fn load_dir_within(&mut self, dir: &Path, total: u64) -> Result<usize, SchemaError> {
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
        let mut left = total;
        let mut loaded = 0usize;
        for path in paths {
            self.register_toml(&read_dir_schema_file(&path, &mut left, total)?)?;
            loaded += 1;
        }
        Ok(loaded)
    }

    /// Loads all valid `*.toml` schemas from `dir`, continuing past invalid files and
    /// returning `(loaded_count, error_messages)`.
    ///
    /// Files that would take the files read past 16 MiB in all are skipped (and reported) unread.
    pub fn load_dir_lenient(&mut self, dir: impl AsRef<Path>) -> (usize, Vec<String>) {
        self.load_dir_lenient_within(dir.as_ref(), MAX_SCHEMA_DIR_BYTES)
    }

    /// Like [`Self::load_dir_lenient`], but returns each schema it registered with the file it was
    /// loaded from, in file-name order. A caller that lists the loaded files then lists exactly the
    /// files the registry took, under the same 16 MiB total, without reading them a second time.
    pub fn load_dir_lenient_with_paths(
        &mut self,
        dir: impl AsRef<Path>,
    ) -> (Vec<(PathBuf, Arc<SchemaSpec>)>, Vec<String>) {
        self.load_dir_lenient_with_paths_within(dir.as_ref(), MAX_SCHEMA_DIR_BYTES)
    }

    fn load_dir_lenient_within(&mut self, dir: &Path, total: u64) -> (usize, Vec<String>) {
        let (loaded, errors) = self.load_dir_lenient_with_paths_within(dir, total);
        (loaded.len(), errors)
    }

    fn load_dir_lenient_with_paths_within(
        &mut self,
        dir: &Path,
        total: u64,
    ) -> (Vec<(PathBuf, Arc<SchemaSpec>)>, Vec<String>) {
        let entries = match std::fs::read_dir(dir) {
            Ok(rd) => rd,
            Err(err) => return (Vec::new(), vec![format!("{}: {err}", dir.display())]),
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
                Err(err) => return (Vec::new(), vec![err.to_string()]),
            }
        }
        paths.sort();

        let mut left = total;
        let mut loaded = Vec::new();
        let mut errors = Vec::new();
        for path in paths {
            match read_dir_schema_file(&path, &mut left, total)
                .and_then(|content| self.register_toml(&content))
            {
                Ok(spec) => loaded.push((path, spec)),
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

/// Name of a schema variable together with its hash.
///
/// The hash is worked out once per field (see [`FieldSpec::var_keys`]) with one process-wide
/// random key, so looking a name up in each layer of a scope is an integer probe whatever its
/// length, and crafted names cannot be made to collide.
#[derive(Clone)]
struct VarKey {
    hash: u64,
    name: Arc<str>,
}

impl VarKey {
    fn new(name: &str) -> Self {
        static HASHER: OnceLock<RandomState> = OnceLock::new();
        Self {
            hash: HASHER.get_or_init(RandomState::new).hash_one(name),
            name: Arc::from(name),
        }
    }
}

impl PartialEq for VarKey {
    fn eq(&self, other: &Self) -> bool {
        self.hash == other.hash && self.name == other.name
    }
}

impl Eq for VarKey {}

impl Hash for VarKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_u64(self.hash);
    }
}

impl std::fmt::Debug for VarKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.name.fmt(f)
    }
}

/// Hasher for maps keyed by [`VarKey`]: passes the key's precomputed hash through.
#[derive(Default)]
struct VarKeyHasher(u64);

impl Hasher for VarKeyHasher {
    fn finish(&self) -> u64 {
        self.0
    }

    fn write(&mut self, bytes: &[u8]) {
        // Not reached ([`VarKey`] writes a single `u64`); kept as a plain fold for completeness.
        for &byte in bytes {
            self.0 = self.0.rotate_left(8) ^ u64::from(byte);
        }
    }

    fn write_u64(&mut self, hash: u64) {
        self.0 = hash;
    }
}

type VarMap = HashMap<VarKey, i128, BuildHasherDefault<VarKeyHasher>>;

/// The variables a [`FieldSpec`] sets (its name) and reads, as [`VarKey`]s.
#[derive(Debug, Clone)]
struct FieldVarKeys {
    name: VarKey,
    offset_from: Option<VarKey>,
    len_from: Option<VarKey>,
    count_from: Option<VarKey>,
    switch_on: Option<VarKey>,
    verify_start_from: Option<VarKey>,
    verify_len_from: Option<VarKey>,
}

/// Immutable, shareable layer of schema variables, chained to the layers it extends.
///
/// Lazy array nodes and the items they expand into hold an `Arc` to the scope they were declared
/// in, so capturing variables costs O(1) instead of a copy of every variable seen so far.
#[derive(Default)]
pub(crate) struct VarLayer {
    parent: Option<Arc<VarLayer>>,
    vars: VarMap,
}

impl std::fmt::Debug for VarLayer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Summarize ancestors instead of printing every node's copy of the whole chain.
        let ancestors = std::iter::successors(self.parent.as_deref(), |l| l.parent.as_deref());
        f.debug_struct("VarLayer")
            .field("vars", &self.vars)
            .field("ancestors", &ancestors.count())
            .finish()
    }
}

/// Mutable variable scope: fresh local values layered over a shared, frozen base.
///
/// A lookup that misses the local values probes each frozen layer down the chain, so the chain is
/// kept short: a scope's own layers (those above `origin`) number O(log n) for n variables (see
/// [`VarScope::snapshot`]), and scopes nest once per array, at most [`MAX_SCHEMA_DEPTH`] deep.
#[derive(Default)]
struct VarScope {
    /// Shared layer this scope was opened over; its own layers are stacked on top of it.
    origin: Option<Arc<VarLayer>>,
    /// Newest frozen layer (`origin` until the first snapshot).
    base: Option<Arc<VarLayer>>,
    local: VarMap,
}

impl VarScope {
    fn new(origin: Option<Arc<VarLayer>>) -> Self {
        Self {
            base: origin.clone(),
            origin,
            local: VarMap::default(),
        }
    }

    fn get(&self, key: &VarKey) -> Option<i128> {
        #[cfg(test)]
        tests::VAR_LOOKUPS.with(|n| n.set(n.get() + 1));
        if let Some(&val) = self.local.get(key) {
            return Some(val);
        }
        let mut layer = self.base.as_deref();
        while let Some(frozen) = layer {
            #[cfg(test)]
            tests::LAYER_PROBES.with(|n| n.set(n.get() + 1));
            if let Some(&val) = frozen.vars.get(key) {
                return Some(val);
            }
            layer = frozen.parent.as_deref();
        }
        None
    }

    fn insert(&mut self, key: &VarKey, val: i128) {
        if let Some(slot) = self.local.get_mut(key) {
            *slot = val;
        } else {
            self.local.insert(key.clone(), val);
        }
    }

    /// Captures the current variables by freezing (moving, not copying) the local values into a
    /// new shared layer; later inserts go to a fresh local map.
    ///
    /// The new layer absorbs this scope's own layers below it while it holds at least half as
    /// many variables as the next one (the logarithmic method). Each own layer then holds less than
    /// half as many as the one below it, so a scope stacks O(log n) of them however many arrays
    /// it declares, and each variable is copied O(log n) times. Layers from `origin` down are
    /// shared with other scopes and never copied.
    fn snapshot(&mut self) -> Option<Arc<VarLayer>> {
        if self.local.is_empty() {
            return self.base.clone();
        }
        let mut vars = std::mem::take(&mut self.local);
        let mut parent = self.base.take();
        while let Some(below) = &parent {
            let shared = self
                .origin
                .as_ref()
                .is_some_and(|origin| Arc::ptr_eq(origin, below));
            if shared || vars.len() * 2 <= below.vars.len() {
                break;
            }
            for (key, &val) in &below.vars {
                // Newer values are already in `vars` and shadow older ones.
                vars.entry(key.clone()).or_insert(val);
            }
            parent = below.parent.clone();
        }
        self.base = Some(Arc::new(VarLayer { parent, vars }));
        self.base.clone()
    }
}

/// Work allowed for one schema operation: a [`parse_top`] or [`expand_array`] call (each GUI
/// parse or expansion gets a fresh one), all expansions of one
/// [`ParsedDocument::expand_to_depth`](crate::parser::ParsedDocument::expand_to_depth) call, or a
/// whole integrity scan.
#[derive(Debug)]
pub(crate) struct EvalBudget {
    /// Field evaluations left.
    pub(crate) steps: usize,
    /// Bitfield nodes left to build. A field whose bitfields do not all fit is shown without them,
    /// with a note, so however many bitfields fields declare, they cannot make an evaluation build
    /// more than [`MAX_BITFIELD_NODES`] nodes, nor leave fields out.
    pub(crate) bitfield_nodes: usize,
    /// Bytes `verify` checksums may still hash; past it they render `[UNVERIFIED: budget]`.
    pub(crate) verify_bytes: u64,
    /// Field evaluations left for walking variable-width arrays to find where they end. A separate
    /// pool, so measuring never starves the fields that are actually displayed.
    pub(crate) measure_steps: usize,
    /// Like `measure_steps`, for arrays that put the cursor back afterwards (`restore_cursor`),
    /// themselves or through a struct or switch around them. Where those end does not move the
    /// cursor past the field that puts it back, so they draw on a pool of their own and cannot
    /// leave the arrays after that field unmeasured.
    pub(crate) restore_measure_steps: usize,
    /// Set while measuring: `steps` is then the measure pool, and fields only move the cursor and
    /// record their values (no nodes, labels or checksums).
    measuring: bool,
    /// Set while measuring once part of the walk cannot be done: where it ends is then unknown.
    measure_failure: Option<ExtentUnknown>,
    /// Structs and switches around the field being evaluated that put the cursor back afterwards
    /// (`restore_cursor`): in the evaluation shown, or while measuring, inside the measured item.
    /// Where anything inside them ends does not move the cursor past them, so arrays there draw on
    /// `restore_measure_steps`, and while measuring, backward jumps and arrays of unknown extent
    /// there do not fail the walk.
    restoring: usize,
    /// The `verify` fields checked so far.
    checked_sums: CheckedSums,
    /// Number of `verify` fields checked so far, for the integrity scan to report.
    pub(crate) verified: usize,
    /// Set once a `verify` field could not be checked. That includes those that are not even
    /// reached, if [`Self::track_verify`] was told about them.
    pub(crate) unverified: bool,
    /// The last field that is or holds a `verify` field, for each field list that has any, by the
    /// address of the list.
    last_verify: HashMap<usize, usize>,
    /// What is missing so far in the current parse or expansion, if that is tracked.
    gap: Gap,
    /// Set if `gap` is tracked, as only the integrity scan needs to know: how many fields inside
    /// skipped ones may still be looked through for it.
    gap_steps: Option<usize>,
}

/// What the fields read so far lack, and what that means for the fields after them. Each kind of
/// gap includes those before it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Gap {
    None,
    /// The file has no bytes for a number: its variable is missing.
    Skipped,
    /// The end of an array is unknown: it claims the rest of the file, as if that ended there.
    EndUnknown,
    /// A field was left out by a limit or could not be read, or a variable is outdated: the next
    /// fields may be read at the wrong place.
    LeftOut,
}

impl Default for EvalBudget {
    fn default() -> Self {
        Self {
            steps: MAX_EVAL_STEPS,
            bitfield_nodes: MAX_BITFIELD_NODES,
            verify_bytes: MAX_VERIFY_TOTAL_BYTES,
            measure_steps: MAX_MEASURE_STEPS,
            restore_measure_steps: MAX_MEASURE_STEPS,
            measuring: false,
            measure_failure: None,
            restoring: 0,
            checked_sums: CheckedSums::default(),
            verified: 0,
            unverified: false,
            last_verify: HashMap::new(),
            gap: Gap::None,
            gap_steps: None,
        }
    }
}

/// A `verify` field that was checked: where its u32 is and in which byte order, and the range its
/// checksum covers and how.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CheckedSum {
    position: u64,
    little_endian: bool,
    range: std::ops::Range<u64>,
    algo: ChecksumAlgo,
}

impl CheckedSum {
    /// The bytes the field should hold for what its range holds in `source`, or `None` if that
    /// cannot be read.
    pub(crate) fn expected_bytes(&self, source: &dyn ByteSource) -> Option<Vec<u8>> {
        let len = self.range.end - self.range.start;
        let expected = compute_schema_checksum(source, self.range.start, len, self.algo)?;
        Some(if self.little_endian {
            expected.to_le_bytes().to_vec()
        } else {
            expected.to_be_bytes().to_vec()
        })
    }

    /// Where the u32s start that overlap the range: up to 3 bytes before it.
    pub(crate) fn covered_positions(&self) -> std::ops::Range<u64> {
        if self.range.is_empty() {
            return 0..0;
        }
        self.range.start.saturating_sub(3)..self.range.end
    }
}

/// Why a checksum is left unverified rather than closing a loop (see [`CheckedSums`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SumLoop {
    /// It shares bytes with a checked field that is not the same check: repairing either can
    /// change the other.
    Overlaps,
    /// Its range covers checked fields that, through the ranges of those they cover, cover it.
    Covers,
}

/// The `verify` fields an evaluation has checked, to tell whether another one would depend on
/// itself. A checked field depends on the checked fields in its range, as repairing them changes
/// its checksum, and on those that share its bytes, as repairing them changes its value. Repairs
/// of fields that depend on each other in a loop change what the others are checked against, so
/// they never settle. The field that would close a loop is left unverified instead: checked
/// fields then depend on each other only as nested checksums do, and repairs settle.
#[derive(Debug, Default)]
struct CheckedSums {
    sums: Vec<CheckedSum>,
    /// Index into `sums` of the field at each position. Checked fields never share bytes: one that
    /// would is left unverified, unless it is the same check reached again (as through a field
    /// that puts the cursor back), which is not recorded twice.
    by_position: BTreeMap<u64, usize>,
    /// The bytes the ranges of `sums` cover, as disjoint ranges `start -> end`. A field outside
    /// them is in the range of no checked field, so checking it closes no loop.
    covered: BTreeMap<u64, u64>,
    /// For each of `sums`, the last `find_loop` query that reached it.
    reached: Vec<u64>,
    query: u64,
    /// Checked fields looked at by all queries so far.
    visits: usize,
}

impl CheckedSums {
    /// Whether checking `sum` would close a loop of fields that depend on each other. `Err(())`
    /// once the queries of this evaluation have looked at [`MAX_CHECKED_SUM_VISITS`] fields.
    fn find_loop(&mut self, sum: &CheckedSum) -> Result<Option<SumLoop>, ()> {
        let Self {
            sums,
            by_position,
            covered,
            reached,
            query,
            visits,
        } = self;
        *query += 1;
        let mut visit = || {
            *visits += 1;
            if *visits > MAX_CHECKED_SUM_VISITS {
                Err(())
            } else {
                Ok(())
            }
        };
        // The checked fields whose u32s overlap `bytes`: those starting up to 3 bytes before it.
        let overlapping = |bytes: &std::ops::Range<u64>| {
            by_position
                .range(bytes.start.saturating_sub(3)..bytes.end)
                .map(|(_, &index)| index)
        };

        let field = sum.position..sum.position.saturating_add(4);
        if let Some(index) = overlapping(&field).next() {
            visit()?;
            // A field that shares bytes with the same check has no others to share them with, and
            // whether that check closes a loop was settled when it was recorded.
            return Ok((sums[index] != *sum).then_some(SumLoop::Overlaps));
        }
        // The checked fields whose ranges cover the field, if any, are those a loop would go
        // through. With none, there is no need to look for them: as for checksums that each cover
        // the ones before them, or that cover no others.
        let in_a_range = covered
            .range(..field.end)
            .next_back()
            .is_some_and(|(_, &end)| end > field.start);
        if !in_a_range {
            return Ok(None);
        }
        // Look in the range of each field reached, from the range of `sum` on, for the fields it
        // depends on in turn; only in bytes not looked in yet, so each is reached once.
        let mut seen = BTreeMap::new();
        let mut todo = vec![sum.range.clone()];
        while let Some(bytes) = todo.pop() {
            for unseen in add_unseen(&mut seen, bytes) {
                for index in overlapping(&unseen) {
                    visit()?;
                    // A field that also overlaps bytes looked in before was reached then.
                    if reached[index] == *query {
                        continue;
                    }
                    reached[index] = *query;
                    let range = &sums[index].range;
                    if !range.is_empty() && range.start < field.end && field.start < range.end {
                        return Ok(Some(SumLoop::Covers));
                    }
                    todo.push(range.clone());
                }
            }
        }
        Ok(None)
    }

    /// Records a checked field that [`Self::find_loop`] found closes no loop.
    fn record(&mut self, sum: CheckedSum) {
        if let std::collections::btree_map::Entry::Vacant(entry) =
            self.by_position.entry(sum.position)
        {
            entry.insert(self.sums.len());
            add_unseen(&mut self.covered, sum.range.clone());
            self.sums.push(sum);
            self.reached.push(0);
        }
    }
}

/// Adds `bytes` to `seen`, disjoint ranges kept as `start -> end`, and returns the parts of it that
/// were not in them yet.
fn add_unseen(
    seen: &mut BTreeMap<u64, u64>,
    bytes: std::ops::Range<u64>,
) -> Vec<std::ops::Range<u64>> {
    let mut unseen = Vec::new();
    let within_seen = seen
        .range(..=bytes.start)
        .next_back()
        .is_some_and(|(_, &end)| end >= bytes.end);
    if bytes.is_empty() || within_seen {
        return unseen;
    }
    // The ranges that overlap or touch `bytes`, last first: as they are disjoint, their ends are
    // in the same order as their starts.
    let touching: Vec<(u64, u64)> = seen
        .range(..=bytes.end)
        .rev()
        .take_while(|&(_, &end)| end >= bytes.start)
        .map(|(&start, &end)| (start, end))
        .collect();
    let (mut merged, mut at) = (bytes.clone(), bytes.start);
    for &(start, end) in touching.iter().rev() {
        if at < start {
            unseen.push(at..start);
        }
        at = at.max(end);
        merged = merged.start.min(start)..merged.end.max(end);
        seen.remove(&start);
    }
    if at < bytes.end {
        unseen.push(at..bytes.end);
    }
    seen.insert(merged.start, merged.end);
    unseen
}

/// Why a variable-width array's end could not be found. The array then claims the rest of the
/// file, so fields after it are left out rather than decoded at a wrong offset.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExtentUnknown {
    /// The measure pool ran out before the walk reached the end.
    Budget,
    /// Items do not simply follow each other: a field in them jumps backwards (an `offset` or
    /// `offset_from` without `restore_cursor`, and not inside a field with one), or they nest
    /// deeper than fields are evaluated.
    Layout,
}

impl ExtentUnknown {
    /// Suffix for the array's summary.
    fn note(self) -> &'static str {
        match self {
            Self::Budget => " (extent unknown: measure budget)",
            Self::Layout => " (extent unknown)",
        }
    }
}

impl EvalBudget {
    /// Gives the next evaluation of a multi-expansion operation its own field evaluations and
    /// bitfield nodes, while the verify and measure pools stay shared by the whole operation.
    pub(crate) fn refill_steps(&mut self) {
        self.steps = MAX_EVAL_STEPS;
        self.bitfield_nodes = MAX_BITFIELD_NODES;
        // Variables that were missing before an array are also missing in its items.
        self.gap = self.gap.min(Gap::Skipped);
    }

    /// Makes [`Self::unverified`] tell when `verify` fields in `fields`, or anywhere inside them,
    /// are not reached. Returns `false` if there are none.
    pub(crate) fn track_verify(&mut self, fields: &[FieldSpec]) -> bool {
        let mut last = None;
        for (idx, field) in fields.iter().enumerate() {
            let mut has_verify = field.verify.is_some();
            let lists = field.cases.values().chain([&field.fields, &field.default]);
            for list in lists.map(Vec::as_slice).chain([&*field.item_fields]) {
                has_verify |= self.track_verify(list);
            }
            if has_verify {
                last = Some(idx);
            }
        }
        if let Some(last) = last {
            self.last_verify.insert(fields.as_ptr().addr(), last);
            self.gap_steps = Some(MAX_MEASURE_STEPS);
        }
        last.is_some()
    }

    /// The `verify` field at `position`, if it was checked.
    pub(crate) fn checked_sum(&self, position: u64) -> Option<&CheckedSum> {
        let index = *self.checked_sums.by_position.get(&position)?;
        self.checked_sums.sums.get(index)
    }

    /// Notes what the fields read so far lack.
    fn widen_gap(&mut self, gap: Gap) {
        if self.gap_steps.is_some() {
            self.gap = self.gap.max(gap);
        }
    }

    /// `true` if what is missing so far can change where `field` is, its size or its fields.
    fn gap_affects(&self, field: &FieldSpec, vars: &VarScope) -> bool {
        self.gap == Gap::LeftOut || self.gap >= Gap::Skipped && field.lacks_variable(vars)
    }

    /// Records that the fields of the list `fields` are left out from number `from` on, or may be
    /// read at the wrong place.
    pub(crate) fn leave_out(&mut self, fields: &[FieldSpec], from: usize) {
        let last = self.last_verify.get(&fields.as_ptr().addr());
        self.unverified |= last.is_some_and(|&last| last >= from);
        self.widen_gap(Gap::LeftOut);
    }

    /// Records that `field` is skipped, with all that it holds, because it starts at the end of the
    /// file, or `past_end`.
    fn skip(&mut self, field: &FieldSpec, vars: &VarScope, past_end: bool) {
        if self.gap_steps.is_none() {
            return;
        }
        self.unverified |= field.verify.is_some();
        if schema_kind_to_inspector(field.kind).is_some() {
            // Of two numbers with the same name, later fields would take the first for the second.
            let outdated = vars.get(&field.var_keys().name).is_some();
            self.widen_gap(if outdated { Gap::LeftOut } else { Gap::Skipped });
        }
        // An array may end with the file, unless a variable counts its items.
        let may_end = field.count.is_some() && !past_end && self.gap < Gap::EndUnknown;
        let inner = match field.kind {
            FieldKind::Struct => &field.fields,
            FieldKind::Switch => field.selected_branch(vars).1,
            FieldKind::Array if !may_end && field.item_count(vars) > 0 => &*field.item_fields,
            _ => &[],
        };
        for (idx, field) in inner.iter().enumerate() {
            let steps_left = self.gap_steps.and_then(|steps| steps.checked_sub(1));
            if steps_left.is_none() || self.gap_affects(field, vars) {
                self.leave_out(inner, idx);
                break;
            }
            self.gap_steps = steps_left;
            self.skip(field, vars, past_end);
        }
    }
}

pub(crate) fn parse_top(
    source: &dyn ByteSource,
    schema: &SchemaSpec,
    ids: &mut IdGen,
    limits: &ParseLimits,
    budget: &mut EvalBudget,
) -> Vec<StructureNode> {
    let mut vars = VarScope::default();
    let mut cursor = 0u64;
    eval_fields(
        source,
        &schema.fields,
        schema.endian,
        &mut cursor,
        &mut vars,
        ids,
        limits,
        0,
        budget,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn expand_array(
    source: &dyn ByteSource,
    ids: &mut IdGen,
    limits: &ParseLimits,
    start_offset: u64,
    count: u64,
    counted: bool,
    default_endian: SchemaEndian,
    item_fields: &[FieldSpec],
    base_vars: Option<&Arc<VarLayer>>,
    depth: usize,
    budget: &mut EvalBudget,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let max_items = usize::try_from(count)
        .unwrap_or(usize::MAX)
        .min(limits.max_nodes_per_expand);
    let mut cursor = start_offset;
    let mut out = Vec::with_capacity(max_items);

    for idx in 0..count {
        if cursor >= file_len {
            if counted || budget.gap >= Gap::EndUnknown {
                budget.leave_out(item_fields, 0);
            }
            break;
        }
        if idx >= max_items as u64 || budget.steps == 0 {
            budget.leave_out(item_fields, 0);
            break;
        }
        let item_start = cursor;
        let mut item_vars = VarScope::new(base_vars.cloned());
        let children = eval_fields(
            source,
            item_fields,
            default_endian,
            &mut cursor,
            &mut item_vars,
            ids,
            limits,
            depth + 1,
            budget,
        );
        if (budget.gap == Gap::LeftOut || cursor < item_start) && idx + 1 < count {
            budget.leave_out(item_fields, 0);
        }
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

/// Byte length of a variable-width array, found by walking its items the way [`expand_array`]
/// does, but over all `count` items and without building nodes, labels or checksums. Draws on
/// `budget.measure_steps`, or on `budget.restore_measure_steps` for an array that puts the cursor
/// back afterwards (`restore_cursor`) or sits in a struct or switch that does; fails if that runs
/// out before the end is known, or if the items cannot be walked one after another.
#[allow(clippy::too_many_arguments)]
fn measure_array_len(
    source: &dyn ByteSource,
    item_fields: &[FieldSpec],
    default_endian: SchemaEndian,
    start: u64,
    count: u64,
    restore_cursor: bool,
    base_vars: Option<&Arc<VarLayer>>,
    limits: &ParseLimits,
    depth: usize,
    budget: &mut EvalBudget,
) -> Result<u64, ExtentUnknown> {
    if budget.measuring {
        // An array nested in measured items: share the active pool, but walk with a failure and
        // restore context of its own. The caller decides whether the walk it is part of fails too.
        let outer_failure = budget.measure_failure.take();
        let outer_restoring = std::mem::take(&mut budget.restoring);
        let extent = walk_array_items(
            source,
            item_fields,
            default_endian,
            start,
            count,
            base_vars,
            limits,
            depth,
            budget,
        );
        budget.restoring = outer_restoring;
        budget.measure_failure = outer_failure;
        return extent;
    }
    let pool_steps = if restore_cursor || budget.restoring > 0 {
        &mut budget.restore_measure_steps
    } else {
        &mut budget.measure_steps
    };
    let mut pool = EvalBudget {
        steps: *pool_steps,
        bitfield_nodes: 0,
        verify_bytes: 0,
        measure_steps: 0,
        restore_measure_steps: 0,
        measuring: true,
        measure_failure: None,
        restoring: 0,
        checked_sums: CheckedSums::default(),
        verified: 0,
        unverified: false,
        last_verify: HashMap::new(),
        gap: budget.gap,
        gap_steps: budget.gap_steps,
    };
    // Depth counts from the array itself: where it sits in the displayed tree does not change
    // where it ends, and a validated schema then never reaches the depth limit.
    let extent = walk_array_items(
        source,
        item_fields,
        default_endian,
        start,
        count,
        base_vars,
        limits,
        0,
        &mut pool,
    );
    *pool_steps = pool.steps;
    budget.gap_steps = pool.gap_steps;
    if pool.gap == Gap::LeftOut && !restore_cursor {
        // So the array may end elsewhere, too, and the fields after it start there.
        budget.widen_gap(Gap::LeftOut);
    }
    extent
}

/// Walks the items of an array for [`measure_array_len`], with `budget` measuring.
#[allow(clippy::too_many_arguments)]
fn walk_array_items(
    source: &dyn ByteSource,
    item_fields: &[FieldSpec],
    default_endian: SchemaEndian,
    start: u64,
    count: u64,
    base_vars: Option<&Arc<VarLayer>>,
    limits: &ParseLimits,
    depth: usize,
    budget: &mut EvalBudget,
) -> Result<u64, ExtentUnknown> {
    let file_len = source.len();
    let mut ids = IdGen::new(0);
    let mut cursor = start;
    for _ in 0..count {
        if cursor >= file_len {
            break;
        }
        if budget.steps == 0 {
            // Items are left unwalked.
            return Err(ExtentUnknown::Budget);
        }
        let item_start = cursor;
        let mut item_vars = VarScope::new(base_vars.cloned());
        eval_fields(
            source,
            item_fields,
            default_endian,
            &mut cursor,
            &mut item_vars,
            &mut ids,
            limits,
            depth + 1,
            budget,
        );
        if let Some(reason) = budget.measure_failure.take() {
            return Err(reason);
        }
        if cursor <= item_start {
            // The item took up no room, so neither will the rest: the array ends here. (Ending
            // before its start takes a backwards jump, which fails the walk above.)
            break;
        }
    }
    Ok(cursor.clamp(start, file_len) - start)
}

#[allow(clippy::too_many_arguments)]
fn eval_fields(
    source: &dyn ByteSource,
    fields: &[FieldSpec],
    default_endian: SchemaEndian,
    cursor: &mut u64,
    vars: &mut VarScope,
    ids: &mut IdGen,
    limits: &ParseLimits,
    depth: usize,
    budget: &mut EvalBudget,
) -> Vec<StructureNode> {
    let file_len = source.len();
    let mut out = Vec::new();
    if depth > limits.max_depth || depth > MAX_SCHEMA_DEPTH {
        if budget.measuring && !fields.is_empty() && budget.restoring == 0 {
            // Skipped fields would make the measured length wrong: report it as unknown instead.
            budget.measure_failure.get_or_insert(ExtentUnknown::Layout);
        }
        if !fields.is_empty() {
            budget.leave_out(fields, 0);
        }
        return out;
    }

    for (idx, field) in fields.iter().enumerate() {
        if budget.measuring && budget.measure_failure.is_some() {
            break;
        }
        if budget.steps == 0 {
            if budget.measuring {
                // A field is left unwalked, so the measured length would come out short.
                budget.measure_failure.get_or_insert(ExtentUnknown::Budget);
            }
            budget.leave_out(fields, idx);
            break;
        }
        // The node cap bounds what is displayed; a measurement must see every field (its pool
        // bounds the work instead).
        if out.len() >= limits.max_nodes_per_expand && !budget.measuring {
            budget.leave_out(fields, idx);
            break;
        }
        budget.steps -= 1;
        if budget.gap_affects(field, vars) {
            budget.leave_out(fields, idx);
        }

        let saved_cursor = *cursor;
        if let Some(abs_off) = field.offset {
            *cursor = abs_off;
        } else if let Some(key) = &field.var_keys().offset_from {
            let Some(val) = vars.get(key) else {
                continue;
            };
            let Ok(abs_off) = u64::try_from(val) else {
                continue;
            };
            *cursor = abs_off;
        }
        if budget.measuring
            && budget.restoring == 0
            && !field.restore_cursor
            && *cursor < saved_cursor
        {
            // Later items would start inside earlier ones: where the array ends is unknown.
            budget.measure_failure.get_or_insert(ExtentUnknown::Layout);
            break;
        }

        if *cursor >= file_len {
            budget.skip(field, vars, *cursor > file_len);
            if field.restore_cursor {
                *cursor = saved_cursor;
            }
            continue;
        }

        let eff_endian = field.endian.unwrap_or(default_endian);
        let is_le = eff_endian.is_le();
        let field_start = *cursor;
        let node = match field.kind {
            FieldKind::U8 => eval_scalar(
                source,
                field,
                eff_endian,
                cursor,
                vars,
                ids,
                depth,
                budget,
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
                budget,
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
                budget,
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
                budget,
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
                budget,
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
                budget,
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
                budget,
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
                budget,
                8,
                |s, o| read_u64(s, o, is_le).map(|v| (v as i64) as i128),
            ),
            FieldKind::F32 => {
                if let Some(next) = cursor.checked_add(4)
                    && next <= file_len
                    && let Some(raw) = read_u32(source, *cursor, is_le)
                {
                    let node = (!budget.measuring).then(|| {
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
                        node
                    });
                    *cursor = next;
                    node
                } else {
                    None
                }
            }
            FieldKind::F64 => {
                if let Some(next) = cursor.checked_add(8)
                    && next <= file_len
                    && let Some(raw) = read_u64(source, *cursor, is_le)
                {
                    let node = (!budget.measuring).then(|| {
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
                        node
                    });
                    *cursor = next;
                    node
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
                let node = (!budget.measuring).then(|| {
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
                    node
                });
                *cursor = cursor.saturating_add(avail);
                node
            }
            FieldKind::CString => {
                let max_l = field.max_len.unwrap_or(256).clamp(1, 4096);
                let raw = read_vec_bounded(source, *cursor, max_l).unwrap_or_default();
                let nul_pos = raw.iter().position(|&b| b == 0);
                let actual_len = nul_pos.map(|p| p + 1).unwrap_or(raw.len()) as u64;
                let node = (!budget.measuring).then(|| {
                    let text = String::from_utf8_lossy(&raw[..nul_pos.unwrap_or(raw.len())]);
                    StructureNode::leaf(
                        ids,
                        &field.name,
                        format!("\"{text}\" ({actual_len} B)"),
                        *cursor,
                        actual_len,
                        field_color(field, ColorTag::Metadata),
                        depth,
                    )
                });
                *cursor = cursor.saturating_add(actual_len);
                node
            }
            FieldKind::Struct => {
                let start = *cursor;
                budget.restoring += usize::from(field.restore_cursor);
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
                budget.restoring -= usize::from(field.restore_cursor);
                let len = cursor.saturating_sub(start);
                (!budget.measuring).then(|| {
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
                    node
                })
            }
            // Measuring: where an array that puts the cursor back ends cannot move the walk, and the
            // variables its items set stay in their own scopes, so there is nothing to walk.
            FieldKind::Array if budget.measuring && field.restore_cursor => None,
            FieldKind::Array => {
                let count = field.item_count(vars);
                if count > 0 {
                    let scope = vars.snapshot();
                    let mut note = "";
                    let (span_len, advance) = match field.item_width() {
                        Some(0) => (0, 0),
                        Some(stride) => {
                            let avail = count.saturating_mul(stride).min(file_len - *cursor);
                            (avail, avail)
                        }
                        // Variable-width items: walk them so following fields start where the
                        // array really ends. If the walk fails, claim the rest of the file
                        // rather than decode later fields at a wrong offset.
                        None => {
                            let len = match measure_array_len(
                                source,
                                &field.item_fields,
                                eff_endian,
                                *cursor,
                                count,
                                field.restore_cursor,
                                scope.as_ref(),
                                limits,
                                depth,
                                budget,
                            ) {
                                Ok(len) => len,
                                Err(reason) => {
                                    // While measuring, the walk this array is part of fails too,
                                    // unless the cursor is put back after a field around the
                                    // array, so that where the array ends does not matter there.
                                    // (Arrays that put it back themselves are not walked then.)
                                    // Out of budget, that walk cannot go on either way.
                                    if budget.measuring
                                        && (reason == ExtentUnknown::Budget
                                            || budget.restoring == 0)
                                    {
                                        budget.measure_failure.get_or_insert(reason);
                                    }
                                    if !field.restore_cursor {
                                        budget.widen_gap(Gap::EndUnknown);
                                    }
                                    note = reason.note();
                                    file_len - *cursor
                                }
                            };
                            (len, len)
                        }
                    };
                    let node = (!budget.measuring).then(|| {
                        StructureNode::lazy(
                            ids,
                            &field.name,
                            format!("{count} items{note}"),
                            *cursor,
                            span_len,
                            field_color(field, ColorTag::Table),
                            depth,
                            ExpandToken::SchemaArray {
                                offset: *cursor,
                                count,
                                counted: field.count.is_none(),
                                default_endian: eff_endian,
                                item_fields: Arc::clone(&field.item_fields),
                                vars: scope,
                            },
                        )
                    });
                    *cursor = cursor.saturating_add(advance);
                    node
                } else {
                    None
                }
            }
            FieldKind::Switch => {
                let (disc, selected_branch) = field.selected_branch(vars);
                let start = *cursor;
                budget.restoring += usize::from(field.restore_cursor);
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
                budget.restoring -= usize::from(field.restore_cursor);
                let len = cursor.saturating_sub(start);
                (!budget.measuring).then(|| {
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
                    node
                })
            }
        };

        out.extend(node);
        let can_be_empty = matches!(
            field.kind,
            FieldKind::Bytes
                | FieldKind::Ascii
                | FieldKind::Utf8
                | FieldKind::Struct
                | FieldKind::Array
                | FieldKind::Switch
        );
        if *cursor == field_start && !can_be_empty {
            // The file ends inside the field, or cannot be read there.
            budget.leave_out(fields, idx);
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
    vars: &mut VarScope,
    ids: &mut IdGen,
    depth: usize,
    budget: &mut EvalBudget,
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
    let keys = field.var_keys();
    vars.insert(&keys.name, val);
    if budget.measuring {
        // A measurement only needs where the field ends and its value: no label, checksum or node.
        *cursor = next;
        return None;
    }

    let mut formatted = if let Some(label) = field.enum_label(val) {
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
        let range_start = match (verify.start, keys.verify_start_from.as_ref()) {
            (Some(s), _) => Some(s),
            (None, Some(k)) => vars.get(k).and_then(|v| u64::try_from(v).ok()),
            (None, None) => Some(0),
        };
        let range_len = match (range_start, verify.len, keys.verify_len_from.as_ref()) {
            (Some(_), Some(l), _) => Some(l),
            (Some(_), None, Some(k)) => vars.get(k).and_then(|v| u64::try_from(v).ok()),
            (Some(rs), None, None) => field_offset.checked_sub(rs),
            (None, _, _) => None,
        };

        let expected = match (range_start, range_len) {
            (Some(rs), Some(rl)) if verify_range_fits(source.len(), rs, rl) => {
                if verify_range_covers(rs, rl, field_offset, width) {
                    // Writing the expected value would change the checksummed bytes again.
                    formatted.push_str(" [UNVERIFIED: range covers field]");
                    None
                } else if rl > budget.verify_bytes {
                    // Cumulative cap: a crafted table must not hash e.g. 1024 x 16 MiB per parse.
                    formatted.push_str(" [UNVERIFIED: budget]");
                    None
                } else {
                    let sum = CheckedSum {
                        position: field_offset,
                        little_endian: eff_endian.is_le(),
                        range: rs..rs + rl,
                        algo: verify.algo,
                    };
                    match budget.checked_sums.find_loop(&sum) {
                        // Repairing it would change what checked fields are checked against,
                        // and repairing those would change it again.
                        Ok(Some(SumLoop::Overlaps)) => {
                            formatted.push_str(" [UNVERIFIED: overlaps checksum field]");
                            None
                        }
                        Ok(Some(SumLoop::Covers)) => {
                            formatted.push_str(" [UNVERIFIED: range covers checksum field]");
                            None
                        }
                        Err(()) => {
                            formatted.push_str(" [UNVERIFIED: budget]");
                            None
                        }
                        Ok(None) => {
                            budget.verify_bytes -= rl;
                            let expected = compute_schema_checksum(source, rs, rl, verify.algo);
                            if expected.is_none() {
                                formatted.push_str(" [UNVERIFIED]");
                            } else {
                                budget.checked_sums.record(sum);
                            }
                            expected
                        }
                    }
                }
            }
            _ => {
                formatted.push_str(" [UNVERIFIED]");
                None
            }
        };
        if let Some(expected) = expected {
            budget.verified += 1;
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
            budget.unverified = true;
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

    if field.bits.len() > budget.bitfield_nodes {
        // Each bitfield is a node of its own: past the evaluation's bitfield nodes, fields are
        // still shown, but without them.
        node.summary.push_str(" (bitfields not shown: budget)");
    } else if !field.bits.is_empty() {
        budget.bitfield_nodes -= field.bits.len();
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
            let bf_summary = if let Some(label) = bf.enum_label(i128::from(bf_val)) {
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

/// `true` if a `verify` range lies inside the file and within the per-field hashing cap.
fn verify_range_fits(file_len: u64, start: u64, len: u64) -> bool {
    start.checked_add(len).is_some_and(|end| end <= file_len) && len <= MAX_VERIFY_BYTES
}

/// `true` if the `verify` range `start..start + len` overlaps the checksum field's own bytes.
fn verify_range_covers(start: u64, len: u64, field_offset: u64, width: u64) -> bool {
    len > 0
        && start < field_offset.saturating_add(width)
        && field_offset < start.saturating_add(len)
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
                let n = source.read_chunk(pos, &mut buf[..want]).ok()?;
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
        total = total.checked_add(fixed_field_width(field, depth)?)?;
    }
    Some(total)
}

/// Bytes `field` spans wherever it is placed, if that does not depend on the data.
fn fixed_field_width(field: &FieldSpec, depth: usize) -> Option<u64> {
    Some(match field.kind {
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
    })
}

fn resolve_slice_len(
    field: &FieldSpec,
    cursor: u64,
    file_len: u64,
    vars: &VarScope,
) -> Option<u64> {
    if field.len_to_eof {
        let trim = field.trim_end.unwrap_or(0);
        let end = file_len.saturating_sub(trim);
        return Some(end.saturating_sub(cursor));
    }
    if let Some(l) = field.len {
        return Some(l);
    }
    if let Some(key) = &field.var_keys().len_from {
        return vars.get(key).and_then(|v| u64::try_from(v).ok());
    }
    None
}

fn field_color(field: &FieldSpec, default: ColorTag) -> ColorTag {
    field.color.map(ColorTag::from).unwrap_or(default)
}

fn parse_key_i128(raw: &str) -> Option<i128> {
    #[cfg(test)]
    tests::KEY_PARSES.with(|n| n.set(n.get() + 1));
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parser::ParsedDocument;
    use nybble_core::SliceSource;

    thread_local! {
        /// Integer keys parsed on this thread (see `parse_key_i128`).
        pub(super) static KEY_PARSES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// Variable lookups on this thread (see `VarScope::get`).
        pub(super) static VAR_LOOKUPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
        /// Frozen variable layers those lookups probed.
        pub(super) static LAYER_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    }

    #[test]
    fn directory_loads_stop_reading_files_past_their_total_size() {
        let dir =
            std::env::temp_dir().join(format!("nybble-schema-dir-total-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let schema = |id: &str, pad: usize| {
            format!(
                "name = \"{id}\"\nid = \"{id}\"\n[[fields]]\nname = \"A\"\nkind = \"u8\"\n#{}\n",
                "x".repeat(pad)
            )
        };
        let files = [
            ("a.toml", schema("a", 0)),
            ("b.toml", "not = = toml\n".to_owned()),
            ("c.toml", schema("c", 200)),
            ("d.toml", schema("d", 0)),
        ];
        for (name, text) in &files {
            std::fs::write(dir.join(name), text).unwrap();
        }
        let size = |i: usize| files[i].1.len() as u64;
        // Room for a, b and d but not c: files that fail to parse still count, and a file that
        // does not fit is reported while later files that fit still load.
        let total = size(0) + size(1) + size(3);
        assert!(size(2) > size(3));

        let mut reg = SchemaRegistry::new();
        let (loaded, errors) = reg.load_dir_lenient_within(&dir, total);
        assert_eq!(loaded, 2);
        let ids: Vec<_> = reg.schemas.iter().map(|s| s.id.as_str()).collect();
        assert_eq!(ids, ["a", "d"]);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].contains("b.toml") && errors[0].contains("TOML parse error"));
        assert!(errors[1].contains("c.toml") && errors[1].contains("total size limit"));
        // With one byte less, d no longer fits either.
        let (loaded, errors) = SchemaRegistry::new().load_dir_lenient_within(&dir, total - 1);
        assert_eq!((loaded, errors.len()), (1, 3));

        // Strict loading fails on the first file that does not fit.
        std::fs::remove_file(dir.join("b.toml")).unwrap();
        let err = SchemaRegistry::new()
            .load_dir_within(&dir, size(0) + size(3))
            .unwrap_err()
            .to_string();
        assert!(err.contains("total size limit"), "{err}");
        let all = size(0) + size(2) + size(3);
        assert_eq!(SchemaRegistry::new().load_dir_within(&dir, all).unwrap(), 3);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn directory_loads_count_files_that_are_read_but_not_text() {
        let dir =
            std::env::temp_dir().join(format!("nybble-schema-dir-utf8-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // A file that is not UTF-8 is only found to be so once it has been read, so it takes its
        // size from the total like a file that loads; otherwise a directory of such files would be
        // read in full however large it is.
        let mut bad = vec![b'#'; 600];
        bad.push(0xFF);
        let good = "name = \"b\"\nid = \"b\"\n[[fields]]\nname = \"A\"\nkind = \"u8\"\n";
        std::fs::write(dir.join("a.toml"), &bad).unwrap();
        std::fs::write(dir.join("b.toml"), good).unwrap();
        let total = (bad.len() + good.len()) as u64;

        let (loaded, errors) = SchemaRegistry::new().load_dir_lenient_within(&dir, total);
        assert_eq!(loaded, 1, "{errors:?}");
        assert_eq!(errors.len(), 1, "{errors:?}");
        assert!(errors[0].contains("a.toml") && errors[0].contains("valid UTF-8"));

        let (loaded, errors) = SchemaRegistry::new().load_dir_lenient_within(&dir, total - 1);
        assert_eq!(loaded, 0, "{errors:?}");
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].contains("a.toml") && errors[0].contains("valid UTF-8"));
        assert!(errors[1].contains("b.toml") && errors[1].contains("total size limit"));
        let err = SchemaRegistry::new()
            .load_dir_within(&dir, total)
            .unwrap_err()
            .to_string();
        assert!(err.contains("valid UTF-8"), "{err}");

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn checksums_in_no_checked_range_need_no_loop_search() {
        // 4,096 checksums that each cover the one before, so that each reaches all those before
        // it. No checked range covers any of them, so none can close a loop, and none is looked
        // through to find one.
        let chain = |first: &str| {
            let crcs: Vec<String> = (0..4)
                .map(|i| {
                    format!(
                        "{{ name = \"C{i}\", kind = \"u32\", verify = {{ algo = \"crc32\", start_from = \"C{i}\", len = 4 }} }}"
                    )
                })
                .collect();
            SchemaSpec::from_toml(&format!(
                "name = \"Chain\"\nid = \"chain\"\nendian = \"little\"\n{first}\n[[fields]]\nname = \"Recs\"\nkind = \"array\"\ncount = 1024\nitem_fields = [ {} ]\n",
                crcs.join(", ")
            ))
            .unwrap()
        };
        // Data for the chain from offset `start` on: each field holds the offset of the one before.
        let chain_data = |start: u32| -> Vec<u8> {
            let offsets = (0..4096u32).map(|k| start + 4 * k);
            offsets
                .flat_map(|at| at.wrapping_sub(4).to_le_bytes())
                .collect()
        };
        let expand = |spec: &SchemaSpec, data: Vec<u8>| {
            let src = SliceSource::from(data);
            let mut budget = EvalBudget::default();
            let limits = ParseLimits::default();
            let roots = parse_top(&src, spec, &mut IdGen::new(1), &limits, &mut budget);
            budget.refill_steps();
            let items = expand_root_array(&src, &roots, "Recs", &mut budget);
            let mut verdicts = BTreeMap::new();
            for field in items.iter().flat_map(|item| &item.children) {
                let at = field.summary.find(" [").unwrap();
                let verdict = field.summary[at + 1..].split(" expected").next().unwrap();
                *verdicts.entry(verdict.to_owned()).or_insert(0) += 1;
            }
            (verdicts, budget.checked_sums.visits)
        };
        let counts = |pairs: &[(&str, usize)]| -> BTreeMap<String, usize> {
            let pairs = pairs.iter().map(|&(verdict, n)| (verdict.to_owned(), n));
            pairs.collect()
        };

        // The first field's range starts before the file.
        let (verdicts, visits) = expand(&chain(""), chain_data(0));
        assert_eq!(
            verdicts,
            counts(&[("[MISMATCH", 4095), ("[UNVERIFIED]", 1)])
        );
        assert_eq!(visits, 0);

        // Under a checksum over all of them, each is looked through, which the visit budget
        // bounds: past it, those that reach a checked field are left unverified, and every other
        // one (whose field before it was left unverified) is still checked.
        let first = "[[fields]]\nname = \"All\"\nkind = \"u32\"\nverify = { algo = \"crc32\", start = 4, len = 16384 }";
        let mut data = vec![0; 4];
        data.extend_from_slice(&chain_data(4));
        let (verdicts, visits) = expand(&chain(first), data);
        assert_eq!(
            verdicts,
            counts(&[
                ("[MISMATCH", 2771),
                ("[UNVERIFIED: budget]", 1324),
                ("[UNVERIFIED: range covers checksum field]", 1),
            ])
        );
        assert_eq!(visits, MAX_CHECKED_SUM_VISITS + 1324);
    }

    #[test]
    fn loop_checks_look_in_each_byte_once_and_within_a_budget() {
        let mut seen = BTreeMap::new();
        let mut unseen = |bytes| {
            let parts = add_unseen(&mut seen, bytes).into_iter();
            parts.map(|part| (part.start, part.end)).collect::<Vec<_>>()
        };
        assert_eq!(unseen(10..20), [(10, 20)]);
        assert_eq!(unseen(12..18), []);
        assert_eq!(unseen(30..40), [(30, 40)]);
        assert_eq!(unseen(5..45), [(5, 10), (20, 30), (40, 45)]);
        assert_eq!(unseen(45..50), [(45, 50)]);
        assert_eq!(unseen(60..60), []);
        assert_eq!(unseen(55..58), [(55, 58)]);
        assert_eq!(unseen(0..56), [(0, 5), (50, 55)]);
        assert_eq!(seen.into_iter().collect::<Vec<_>>(), [(0, 58)]);

        let sum = |position, range| CheckedSum {
            position,
            little_endian: true,
            range,
            algo: ChecksumAlgo::Crc32,
        };
        let mut sums = CheckedSums::default();
        sums.record(sum(0, 8..12));
        assert_eq!(sums.find_loop(&sum(8, 0..4)), Ok(Some(SumLoop::Covers)));
        assert_eq!(sums.find_loop(&sum(8, 20..24)), Ok(None));
        sums.record(sum(8, 20..24));
        assert_eq!(sums.find_loop(&sum(20, 1..2)), Ok(Some(SumLoop::Covers)));
        assert_eq!(sums.find_loop(&sum(0, 8..12)), Ok(None));
        sums.record(sum(0, 8..12));
        assert_eq!(sums.sums.len(), 2);
        assert_eq!(sums.find_loop(&sum(0, 8..16)), Ok(Some(SumLoop::Overlaps)));
        assert_eq!(
            sums.find_loop(&sum(11, 30..34)),
            Ok(Some(SumLoop::Overlaps))
        );
        assert_eq!(sums.find_loop(&sum(12, 30..34)), Ok(None));

        // A checksum in the range of no checked field closes no loop, whatever its range holds,
        // and is found to without a look at any checked field.
        let visits = sums.visits;
        assert_eq!(sums.find_loop(&sum(16, 0..64)), Ok(None));
        assert_eq!(sums.visits, visits);

        // Once the queries have looked at as many checked fields as they may, a checksum in the
        // range of one and whose range holds one is left unverified; others need no look.
        sums.visits = MAX_CHECKED_SUM_VISITS;
        assert_eq!(sums.find_loop(&sum(20, 0..4)), Err(()));
        assert_eq!(sums.find_loop(&sum(20, 40..44)), Ok(None));
        assert_eq!(sums.find_loop(&sum(16, 0..4)), Ok(None));

        // An empty range covers nothing: it closes no loop and puts no field in a range.
        let mut sums = CheckedSums::default();
        sums.record(sum(0, 9..9));
        sums.record(sum(16, 8..12));
        assert_eq!(sums.find_loop(&sum(8, 0..8)), Ok(None));
        assert_eq!(sums.covered.iter().collect::<Vec<_>>(), [(&8, &12)]);
    }

    #[test]
    fn fields_allocate_their_lookups_only_when_evaluated() {
        // A loaded schema keeps every field for as long as it is registered, and a large one has
        // far more fields than one parse evaluates. What a field works out when evaluated lives
        // behind a pointer, so a field costs about 500 bytes until then (792 when it was inline).
        let size = std::mem::size_of::<FieldSpec>();
        assert!(size <= 512, "FieldSpec is {size} bytes");

        let spec = SchemaSpec::from_toml(
            "name = \"Lazy\"\nid = \"lazy\"\n[[fields]]\nname = \"A\"\nkind = \"u8\"\n\
             [[fields]]\nname = \"Past\"\nkind = \"u8\"\noffset = 64\n",
        )
        .unwrap();
        assert!(spec.fields.iter().all(|f| f.lookups.get().is_none()));
        // `Past` lies beyond the end of the data, so only `A` is evaluated.
        let src = SliceSource::from(vec![7u8; 4]);
        let doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
        assert_eq!(doc.roots.len(), 1);
        assert!(spec.fields[0].lookups.get().is_some());
        assert!(spec.fields[1].lookups.get().is_none());
    }

    #[test]
    fn looking_through_skipped_fields_is_bounded() {
        // A thousand items look for 20 fields each past the end of the file, and the footer is
        // missing. It is not looked through any more, but counts as unverified.
        let far = vec![r#"{ name = "Far", kind = "u8" }"#; 20].join(", ");
        let spec = SchemaSpec::from_toml(&format!(
            r#"
name = "Far"
id = "far"
fields = [
  {{ name = "Items", kind = "array", count = 1000, item_fields = [
    {{ name = "Item", kind = "cstring" }},
    {{ name = "Table", kind = "struct", offset = 5000, restore_cursor = true, fields = [ {far} ] }},
  ] }},
  {{ name = "Footer", kind = "struct", fields = [
    {{ name = "Crc", kind = "u32", verify = {{ algo = "crc32" }} }},
  ] }},
]"#
        ))
        .unwrap();
        let mut budget = EvalBudget::default();
        assert!(budget.track_verify(&spec.fields));
        parse_top(
            &SliceSource::from(vec![0; 1000]),
            &spec,
            &mut IdGen::new(0),
            &ParseLimits::default(),
            &mut budget,
        );
        assert_eq!((budget.gap_steps, budget.unverified), (Some(0), true));
    }

    #[test]
    fn enum_and_switch_keys_are_parsed_once_not_per_evaluation() {
        // 400 records whose opcode has a 1,000-entry enum and picks one of 1,000 switch cases.
        let labels: Vec<String> = (0..1000).map(|i| format!("\"{i}\" = \"OP_{i}\"")).collect();
        let cases: Vec<String> = (0..1000)
            .map(|i| format!("\"{i}\" = [ {{ name = \"x\", kind = \"u8\" }} ]"))
            .collect();
        let spec = SchemaSpec::from_toml(&format!(
            r#"
name = "Opcodes"
id = "opcodes"
endian = "little"
[[fields]]
name = "Count"
kind = "u16"
[[fields]]
name = "Recs"
kind = "array"
count_from = "Count"
item_fields = [
  {{ name = "Op", kind = "u16", enum_values = {{ {} }} }},
  {{ name = "Body", kind = "switch", switch_on = "Op", cases = {{ {} }}, default = [ {{ name = "y", kind = "u16" }} ] }},
]
[[fields]]
name = "Trailer"
kind = "u32"
"#,
            labels.join(", "),
            cases.join(", ")
        ))
        .unwrap();
        // Even records use a known opcode (one-byte body), odd ones an unknown one (two bytes).
        let mut data = 400u16.to_le_bytes().to_vec();
        for i in 0..400u16 {
            if i % 2 == 0 {
                data.extend_from_slice(&i.to_le_bytes());
                data.push(0xAA);
            } else {
                data.extend_from_slice(&5000u16.to_le_bytes());
                data.extend_from_slice(&[0xBB; 2]);
            }
        }
        data.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        let src = SliceSource::from(data);

        KEY_PARSES.with(|n| n.set(0));
        // Opening measures all 400 records; expanding shows them.
        let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
        let recs_id = doc.roots[1].id;
        assert!(doc.expand_node(&src, recs_id));
        // Each map is indexed once; searching it per evaluation parsed over a million keys.
        assert_eq!(KEY_PARSES.with(|n| n.get()), 2000);

        assert_eq!(doc.roots[2].name, "Trailer");
        assert_eq!(doc.roots[2].summary, "3735928559");
        let items = &doc.roots[1].children;
        assert_eq!(items.len(), 400);
        assert_eq!(items[6].children[0].summary, "OP_6 (6)");
        assert_eq!(items[6].children[1].summary, "case 6 (1 B)");
        assert_eq!(items[7].children[0].summary, "5000");
        assert_eq!(items[7].children[1].summary, "case 5000 (2 B)");
    }

    #[test]
    fn indexed_keys_resolve_as_a_linear_search_would() {
        let spec = SchemaSpec::from_toml(
            r#"
name = "Keys"
id = "keys"
[[fields]]
name = "Op"
kind = "u8"
enum_values = { "1" = "one", "0x1" = "hex one", " 01 " = "padded one", "0X1f" = "thirty-one", "-5" = "minus five", "170141183460469231731687303715884105727" = "max" }
bits = [ { name = "lo", offset = 0, width = 4, enum_values = { "0xF" = "all", "2" = "two" } } ]
[[fields]]
name = "Pick"
kind = "switch"
switch_on = "Op"
cases = { "1" = [ { name = "a", kind = "u8" } ], "0x01" = [ { name = "b", kind = "u8" } ], "0x20" = [ { name = "c", kind = "u8" } ] }
"#,
        )
        .unwrap();
        let op = &spec.fields[0];
        let pick = &spec.fields[1];
        let bits = &op.bits[0];
        fn linear<V>(map: &HashMap<String, V>, val: i128) -> Option<&V> {
            map.iter()
                .find_map(|(k, v)| (parse_key_i128(k) == Some(val)).then_some(v))
        }
        for val in (-40..=40).chain([i128::MAX, i128::MIN, 1 << 70]) {
            assert_eq!(
                op.enum_label(val),
                linear(&op.enum_values, val).map(String::as_str)
            );
            assert_eq!(
                pick.case_branch(val).map(<[FieldSpec]>::as_ptr),
                linear(&pick.cases, val).map(|branch| branch.as_ptr())
            );
            assert_eq!(
                bits.enum_label(val),
                linear(&bits.enum_values, val).map(String::as_str)
            );
        }
        assert_eq!(op.enum_label(31), Some("thirty-one"));
        assert_eq!(op.enum_label(i128::MAX), Some("max"));
        assert_eq!(pick.case_branch(32).unwrap()[0].name, "c");
        assert_eq!(bits.enum_label(15), Some("all"));
        assert_eq!(op.enum_label(2), None);
    }

    /// A record table whose entries checksum `[Off, Off + Len)`.
    const TABLE_SCHEMA: &str = r#"
name = "Table With CRCs"
id = "tblcrc"
endian = "little"
[[fields]]
name = "Magic"
kind = "ascii"
len = 4
[[fields]]
name = "Count"
kind = "u32"
[[fields]]
name = "Records"
kind = "array"
count_from = "Count"
item_fields = [
  { name = "Off", kind = "u32" },
  { name = "Len", kind = "u32" },
  { name = "Crc", kind = "u32", verify = { algo = "crc32", start_from = "Off", len_from = "Len" } },
]
"#;

    /// `TBL1` table of `count` records that all checksum `[off, off + len)`, padded to `file_len`.
    fn table_file(count: u32, off: u32, len: u32, file_len: usize) -> Vec<u8> {
        let mut data = b"TBL1".to_vec();
        data.extend_from_slice(&count.to_le_bytes());
        for _ in 0..count {
            data.extend_from_slice(&off.to_le_bytes());
            data.extend_from_slice(&len.to_le_bytes());
            data.extend_from_slice(&0u32.to_le_bytes());
        }
        data.resize(file_len, 0xAB);
        data
    }

    fn expand_root_array(
        src: &SliceSource,
        roots: &[StructureNode],
        name: &str,
        budget: &mut EvalBudget,
    ) -> Vec<StructureNode> {
        let node = roots.iter().find(|n| n.name == name).unwrap();
        let Some(ExpandToken::SchemaArray {
            offset,
            count,
            counted,
            default_endian,
            item_fields,
            vars,
        }) = &node.expand_token
        else {
            panic!("{name} must be a lazy schema array");
        };
        expand_array(
            src,
            &mut IdGen::new(1_000_000),
            &ParseLimits::default(),
            *offset,
            *count,
            *counted,
            *default_endian,
            item_fields,
            vars.as_ref(),
            node.depth + 1,
            budget,
        )
    }

    #[test]
    fn verify_budget_marks_later_entries_unverified() {
        // Scaled-down tbl bomb: 64 records that each checksum the same 1 KiB data region, with a
        // verify budget that covers only three of them.
        let spec = SchemaSpec::from_toml(TABLE_SCHEMA).unwrap();
        let src = SliceSource::from(table_file(64, 1024, 1024, 2048));
        let mut ids = IdGen::new(1);
        let roots = parse_top(
            &src,
            &spec,
            &mut ids,
            &ParseLimits::default(),
            &mut EvalBudget::default(),
        );

        let mut budget = EvalBudget {
            verify_bytes: 3 * 1024 + 1023,
            ..EvalBudget::default()
        };
        let items = expand_root_array(&src, &roots, "Records", &mut budget);
        assert_eq!(items.len(), 64);
        for (idx, item) in items.iter().enumerate() {
            let crc = &item.children[2];
            assert_eq!(crc.name, "Crc");
            if idx < 3 {
                assert!(
                    crc.summary.contains("[MISMATCH expected"),
                    "{}",
                    crc.summary
                );
                assert!(crc.repair_bytes.is_some());
            } else {
                assert!(
                    crc.summary.ends_with(" [UNVERIFIED: budget]"),
                    "{}",
                    crc.summary
                );
                assert!(crc.repair_bytes.is_none());
            }
        }
        assert_eq!(budget.verify_bytes, 1023);

        // The default per-expansion budget is 64 MiB, so this small table verifies in full.
        assert_eq!(EvalBudget::default().verify_bytes, 64 * 1024 * 1024);
        let items = expand_root_array(&src, &roots, "Records", &mut EvalBudget::default());
        assert!(
            items
                .iter()
                .all(|item| item.children[2].summary.contains("[MISMATCH expected"))
        );
    }

    /// Loaded nodes whose `/`-separated name path (from the roots) is `path`, in tree order.
    fn nodes_at<'a>(roots: &'a [StructureNode], path: &str) -> Vec<&'a StructureNode> {
        let mut level: Vec<&StructureNode> = roots.iter().collect();
        for (i, name) in path.split('/').enumerate() {
            if i > 0 {
                level = level.iter().flat_map(|n| &n.children).collect();
            }
            level.retain(|n| n.name == name || (name == "*" && n.name.starts_with("Item #")));
        }
        level
    }

    #[test]
    fn expand_to_depth_shares_one_verify_budget_across_expansions() {
        // Three groups of two entries that each checksum the same 1 KiB, with a verify budget that
        // covers three entries in all.
        let spec = SchemaSpec::from_toml(
            r#"
name = "Groups With CRC Tables"
id = "grpcrc"
endian = "little"
[[fields]]
name = "GroupCount"
kind = "u32"
[[fields]]
name = "Groups"
kind = "array"
count_from = "GroupCount"
item_fields = [
  { name = "EntryCount", kind = "u32" },
  { name = "Entries", kind = "array", count_from = "EntryCount", item_fields = [
    { name = "Off", kind = "u32" },
    { name = "Len", kind = "u32" },
    { name = "Crc", kind = "u32", verify = { algo = "crc32", start_from = "Off", len_from = "Len" } },
  ] },
]
"#,
        )
        .unwrap();
        let mut data = 3u32.to_le_bytes().to_vec();
        for _ in 0..3 {
            data.extend_from_slice(&2u32.to_le_bytes());
            for word in [1024u32, 1024, 0, 1024, 1024, 0] {
                data.extend_from_slice(&word.to_le_bytes());
            }
        }
        data.resize(2048, 0xAB);
        let src = SliceSource::from(data);

        let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
        let mut budget = EvalBudget {
            verify_bytes: 3 * 1024 + 1023,
            ..EvalBudget::default()
        };
        doc.expand_to_depth_with_budget(&src, 3, 8192, &mut budget);
        let crcs = nodes_at(&doc.roots, "Groups/*/Entries/*/Crc");
        assert_eq!(crcs.len(), 6);
        for (idx, crc) in crcs.iter().enumerate() {
            if idx < 3 {
                assert!(
                    crc.summary.contains("[MISMATCH expected"),
                    "{}",
                    crc.summary
                );
                assert!(crc.repair_bytes.is_some());
            } else {
                assert!(
                    crc.summary.ends_with(" [UNVERIFIED: budget]"),
                    "{}",
                    crc.summary
                );
                assert!(crc.repair_bytes.is_none());
            }
        }
        assert_eq!(budget.verify_bytes, 1023);
    }

    #[test]
    fn expand_to_depth_shares_one_measure_pool_across_expansions() {
        // Four chunks point at one record of three tags.
        let spec = SchemaSpec::from_toml(
            r#"
name = "PtrTables"
id = "ptrtbl"
endian = "little"
[[fields]]
name = "Count"
kind = "u8"
[[fields]]
name = "Chunks"
kind = "array"
count_from = "Count"
item_fields = [
  { name = "RecOff", kind = "u32" },
  { name = "NRec", kind = "u8" },
  { name = "Records", kind = "array", count_from = "NRec", offset_from = "RecOff", restore_cursor = true, item_fields = [
    { name = "NTag", kind = "u8" },
    { name = "Tags", kind = "array", count_from = "NTag", item_fields = [
      { name = "Len", kind = "u8" },
      { name = "Data", kind = "bytes", len_from = "Len" },
    ] },
  ] },
]
"#,
        )
        .unwrap();
        let mut data = vec![4u8];
        for _ in 0..4 {
            data.extend_from_slice(&21u32.to_le_bytes());
            data.push(1);
        }
        data.extend_from_slice(b"\x03\x01a\x01b\x01c\xEE\xEE");
        let src = SliceSource::from(data);
        let expand = |measure_steps, restore_measure_steps| {
            let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
            let mut budget = EvalBudget {
                measure_steps,
                restore_measure_steps,
                ..EvalBudget::default()
            };
            doc.expand_to_depth_with_budget(&src, 3, 8192, &mut budget);
            let extents = |path| -> Vec<(u64, String)> {
                nodes_at(&doc.roots, path)
                    .iter()
                    .map(|n| (n.length, n.summary.clone()))
                    .collect()
            };
            (
                extents("Chunks/*/Records"),
                extents("Chunks/*/Records/*/Tags"),
                budget.measure_steps,
                budget.restore_measure_steps,
            )
        };
        let known = |len, count| (len, format!("{count} items"));
        let unknown = |len, count| {
            (
                len,
                format!("{count} items (extent unknown: measure budget)"),
            )
        };
        const MAX: usize = MAX_MEASURE_STEPS;

        // `Records` puts the cursor back, so measuring one takes eight field evaluations from the
        // pool for such arrays: the record is 7 bytes. Measuring its tags once it is shown takes
        // six from the other pool: they are 6 bytes.
        assert_eq!(
            expand(MAX, MAX),
            (
                vec![known(7, 1); 4],
                vec![known(6, 3); 4],
                MAX - 4 * 6,
                MAX - 4 * 8
            )
        );
        // Twenty evaluations measure two records, or three tag arrays, for the whole call; arrays
        // measured later, in the other expansions too, claim the rest of the file (9 and 8 bytes)
        // instead. Running out of one pool leaves what the other measures alone.
        assert_eq!(
            expand(MAX, 20),
            (
                vec![known(7, 1), known(7, 1), unknown(9, 1), unknown(9, 1)],
                vec![known(6, 3); 4],
                MAX - 4 * 6,
                0
            )
        );
        assert_eq!(
            expand(20, MAX),
            (
                vec![known(7, 1); 4],
                vec![known(6, 3), known(6, 3), known(6, 3), unknown(8, 3)],
                0,
                MAX - 4 * 8
            )
        );
    }

    #[test]
    fn measuring_walks_fields_without_building_nodes() {
        // One field of every kind, with an enum, bitfields and a checksum on the scalars.
        let spec = SchemaSpec::from_toml(
            r#"
name = "Kinds"
id = "kinds"
endian = "little"
[[fields]]
name = "Op"
kind = "u16"
enum_values = { "1" = "ONE" }
bits = [ { name = "lo", offset = 0, width = 4 } ]
[[fields]]
name = "Sum"
kind = "u32"
verify = { algo = "crc32", start = 0, len = 2 }
[[fields]]
name = "F"
kind = "f32"
[[fields]]
name = "D"
kind = "f64"
[[fields]]
name = "Tag"
kind = "ascii"
len = 3
[[fields]]
name = "Txt"
kind = "utf8"
len_from = "Op"
[[fields]]
name = "Name"
kind = "cstring"
[[fields]]
name = "Body"
kind = "struct"
fields = [ { name = "N", kind = "u8" } ]
[[fields]]
name = "Fixed"
kind = "array"
count = 2
item_fields = [ { name = "w", kind = "u16" } ]
[[fields]]
name = "Var"
kind = "array"
count_from = "N"
item_fields = [ { name = "l", kind = "u8" }, { name = "b", kind = "bytes", len_from = "l" } ]
[[fields]]
name = "Pick"
kind = "switch"
switch_on = "Op"
cases = { "1" = [ { name = "One", kind = "u8" } ] }
[[fields]]
name = "End"
kind = "u8"
"#,
        )
        .unwrap();
        let mut data = vec![1, 0, 0, 0, 0, 0];
        data.extend_from_slice(&1f32.to_le_bytes());
        data.extend_from_slice(&1f64.to_le_bytes());
        data.extend_from_slice(b"abcxhi\0\x02\x11\x11\x22\x22\x01a\x02bc\x09\x7F\xEE");
        let src = SliceSource::from(data);
        let eval = |measuring| {
            let mut budget = EvalBudget {
                measuring,
                ..EvalBudget::default()
            };
            let mut vars = VarScope::default();
            let mut cursor = 0;
            let nodes = eval_fields(
                &src,
                &spec.fields,
                spec.endian,
                &mut cursor,
                &mut vars,
                &mut IdGen::new(1),
                &ParseLimits::default(),
                0,
                &mut budget,
            );
            let values = ["Op", "Sum", "N", "One", "End"].map(|name| vars.get(&VarKey::new(name)));
            (nodes, cursor, values, budget)
        };

        let (shown, shown_end, shown_values, shown_budget) = eval(false);
        assert_eq!(shown.len(), 12);
        assert_eq!(shown_end, 37);
        assert_eq!(
            shown_values,
            [Some(1), Some(0), Some(2), Some(9), Some(0x7F)]
        );
        assert_eq!(shown_budget.verify_bytes, MAX_VERIFY_TOTAL_BYTES - 2);

        // Measuring ends in the same place with the same variables, but builds no nodes and
        // hashes nothing. Showing the fields takes 14 steps and builds `Op`'s bitfield; measuring
        // takes 18, the 14 fields plus the 4 fields of `Var`'s items.
        let (walked, walked_end, walked_values, walked_budget) = eval(true);
        assert!(walked.is_empty());
        assert_eq!(walked_end, shown_end);
        assert_eq!(walked_values, shown_values);
        assert_eq!(walked_budget.verify_bytes, MAX_VERIFY_TOTAL_BYTES);
        assert_eq!(shown_budget.steps, MAX_EVAL_STEPS - 14);
        assert_eq!(walked_budget.steps, MAX_EVAL_STEPS - 18);
        assert_eq!(shown_budget.bitfield_nodes, MAX_BITFIELD_NODES - 1);
        assert_eq!(walked_budget.bitfield_nodes, MAX_BITFIELD_NODES);
    }

    #[test]
    fn arrays_too_long_to_measure_claim_the_rest_of_the_file() {
        // A positional field after an array of variable-width records, plus a field anchored at
        // an absolute offset.
        let spec = SchemaSpec::from_toml(
            r#"
name = "VarWidth"
id = "varw"
endian = "little"
[[fields]]
name = "Magic"
kind = "ascii"
len = 4
[[fields]]
name = "Count"
kind = "u8"
[[fields]]
name = "Recs"
kind = "array"
count_from = "Count"
item_fields = [
  { name = "Len", kind = "u8" },
  { name = "Data", kind = "bytes", len_from = "Len" },
]
[[fields]]
name = "Trailer"
kind = "u32"
[[fields]]
name = "Head"
kind = "u8"
offset = 4
"#,
        )
        .unwrap();
        let src = SliceSource::from(b"VAR1\x02\x03abc\x02de\xEF\xBE\xAD\xDE".to_vec());
        let parse = |measure_steps| {
            let mut budget = EvalBudget {
                measure_steps,
                ..EvalBudget::default()
            };
            let roots = parse_top(
                &src,
                &spec,
                &mut IdGen::new(1),
                &ParseLimits::default(),
                &mut budget,
            );
            let layout: Vec<_> = roots
                .iter()
                .map(|n| (n.name.clone(), n.offset, n.length))
                .collect();
            let recs = roots.iter().find(|n| n.name == "Recs").unwrap();
            (layout, recs.summary.clone(), budget.measure_steps)
        };
        let layout = |fields: &[(&str, u64, u64)]| -> Vec<_> {
            fields
                .iter()
                .map(|&(name, off, len)| (name.to_owned(), off, len))
                .collect()
        };

        // Walking both records takes four field evaluations from the measure pool, so a pool of
        // exactly four is enough.
        let expected = [
            ("Magic", 0, 4),
            ("Count", 4, 1),
            ("Recs", 5, 7),
            ("Trailer", 12, 4),
            ("Head", 4, 1),
        ];
        for (pool, left) in [(16, 12), (4, 0)] {
            let (roots, summary, rest) = parse(pool);
            assert_eq!(roots, layout(&expected), "pool {pool}");
            assert_eq!(summary, "2 items");
            assert_eq!(rest, left);
        }

        // Out of measure budget: the array claims the rest of the file, and says so, so the
        // trailer is skipped instead of being decoded inside the records. Anchored fields still
        // decode.
        let expected = [
            ("Magic", 0, 4),
            ("Count", 4, 1),
            ("Recs", 5, 11),
            ("Head", 4, 1),
        ];
        for pool in [3, 0] {
            let (roots, summary, rest) = parse(pool);
            assert_eq!(roots, layout(&expected), "pool {pool}");
            assert_eq!(summary, "2 items (extent unknown: measure budget)");
            assert_eq!(rest, 0);
        }
    }

    #[test]
    fn arrays_whose_items_jump_backwards_claim_the_rest_of_the_file() {
        // Each record ends by reading a header byte at offset 0.
        let schema = |hdr: &str| {
            SchemaSpec::from_toml(&format!(
                r#"
name = "BackOff"
id = "backoff"
endian = "little"
[[fields]]
name = "Count"
kind = "u8"
[[fields]]
name = "Recs"
kind = "array"
count_from = "Count"
item_fields = [
  {{ name = "Len", kind = "u8" }},
  {{ name = "Data", kind = "bytes", len_from = "Len" }},
  {{ name = "Hdr", kind = "u8", {hdr} }},
]
[[fields]]
name = "Trailer"
kind = "u32"
format = "hex"
"#
            ))
            .unwrap()
        };
        let src = SliceSource::from(b"\x02\x02ab\x01c\xEF\xBE\xAD\xDE".to_vec());
        let roots = |spec: &SchemaSpec| {
            let doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), spec);
            doc.roots
                .iter()
                .map(|n| (n.name.clone(), n.offset, n.length, n.summary.clone()))
                .collect::<Vec<_>>()
        };
        let node =
            |name: &str, off, len, summary: &str| (name.to_owned(), off, len, summary.to_owned());

        // The first record ends back where it started: its fields cannot be walked one after the
        // other, so the trailer is left out instead of being read from inside that record.
        assert_eq!(
            roots(&schema("offset = 0")),
            [
                node("Count", 0, 1, "2"),
                node("Recs", 1, 9, "2 items (extent unknown)"),
            ]
        );
        // Reading the header and coming back is fine: the records end where the trailer starts.
        assert_eq!(
            roots(&schema("offset = 0, restore_cursor = true")),
            [
                node("Count", 0, 1, "2"),
                node("Recs", 1, 5, "2 items"),
                node("Trailer", 6, 4, "0xDEADBEEF"),
            ]
        );
        // So are records that take up no room at all.
        let empty = SchemaSpec::from_toml(
            r#"
name = "Empty"
id = "empty"
[[fields]]
name = "Zero"
kind = "u8"
[[fields]]
name = "Recs"
kind = "array"
count = 3
item_fields = [ { name = "Data", kind = "bytes", len_from = "Zero" } ]
[[fields]]
name = "Trailer"
kind = "u8"
"#,
        )
        .unwrap();
        let src = SliceSource::from(b"\x00\x7F".to_vec());
        let doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &empty);
        let summary: Vec<_> = doc
            .roots
            .iter()
            .map(|n| (n.name.as_str(), n.offset, n.length, n.summary.as_str()))
            .collect();
        assert_eq!(
            summary,
            [
                ("Zero", 0, 1, "0"),
                ("Recs", 1, 0, "3 items"),
                ("Trailer", 1, 1, "127"),
            ]
        );
    }

    #[test]
    fn array_nodes_share_item_fields_and_variable_scope() {
        let spec = SchemaSpec::from_toml(
            r#"
name = "Share"
id = "share"
[[fields]]
name = "Ver"
kind = "u8"
[[fields]]
name = "Outer"
kind = "array"
count = 8
item_fields = [
  { name = "t", kind = "u8" },
  { name = "inner", kind = "array", count_from = "Ver", item_fields = [ { name = "b", kind = "u8" } ] },
]
"#,
        )
        .unwrap();
        let src = SliceSource::from(vec![2u8; 64]);
        let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);

        let outer = &doc.roots[1];
        let Some(ExpandToken::SchemaArray {
            item_fields, vars, ..
        }) = &outer.expand_token
        else {
            panic!("Outer must be a lazy schema array");
        };
        assert!(Arc::ptr_eq(item_fields, &spec.fields[1].item_fields));
        let outer_vars = vars.clone().expect("Ver is captured");
        let outer_id = outer.id;
        assert!(doc.expand_node(&src, outer_id));

        let items = &doc.roots[1].children;
        assert_eq!(items.len(), 8);
        for item in items {
            let inner = item.children.iter().find(|n| n.name == "inner").unwrap();
            let Some(ExpandToken::SchemaArray {
                count,
                item_fields,
                vars,
                ..
            }) = &inner.expand_token
            else {
                panic!("inner must be a lazy schema array");
            };
            // `count_from` resolved through the shared outer layer.
            assert_eq!(*count, 2);
            // No per-node copies: the layout and the enclosing variables are shared.
            assert!(Arc::ptr_eq(
                item_fields,
                &spec.fields[1].item_fields[1].item_fields
            ));
            let layer = vars.as_ref().unwrap();
            assert_eq!(layer.vars.len(), 1);
            assert!(Arc::ptr_eq(layer.parent.as_ref().unwrap(), &outer_vars));
        }
    }

    #[test]
    fn var_scope_snapshots_are_immutable_and_chains_stay_logarithmic() {
        let get = |scope: &VarScope, name: &str| scope.get(&VarKey::new(name));
        let mut outer = VarScope::default();
        outer.insert(&VarKey::new("base"), 7);
        let origin = outer.snapshot();

        let mut scope = VarScope::new(origin.clone());
        let mut snaps = Vec::new();
        for i in 0..300i128 {
            scope.insert(&VarKey::new("a"), i);
            scope.insert(&VarKey::new(&format!("v{i}")), i);
            snaps.push(scope.snapshot());
        }
        scope.insert(&VarKey::new("a"), 999);
        assert_eq!(get(&scope, "a"), Some(999));
        assert_eq!(get(&scope, "base"), Some(7));

        for (i, snap) in snaps.iter().enumerate() {
            let view = VarScope::new(snap.clone());
            assert_eq!(get(&view, "a"), Some(i as i128));
            assert_eq!(get(&view, "v0"), Some(0));
            assert_eq!(get(&view, &format!("v{i}")), Some(i as i128));
            assert_eq!(get(&view, &format!("v{}", i + 1)), None);
            assert_eq!(get(&view, "base"), Some(7));
            // Merging never reaches past the shared origin, and each of the scope's own layers
            // holds less than half as many variables as the one below it, so the chain is
            // logarithmic: at most 9 own layers for these at most 301 variables.
            let chain: Vec<&VarLayer> =
                std::iter::successors(snap.as_deref(), |l| l.parent.as_deref()).collect();
            let at_origin = chain
                .iter()
                .position(|l| std::ptr::eq(*l, &**origin.as_ref().unwrap()))
                .expect("the origin stays in the chain");
            assert_eq!(at_origin, chain.len() - 1);
            for pair in chain[..at_origin].windows(2) {
                assert!(pair[0].vars.len() * 2 <= pair[1].vars.len());
            }
            assert!(at_origin <= 9, "{at_origin} own layers");
        }
    }

    #[test]
    fn variable_lookups_in_nested_scopes_probe_few_layers() {
        // Three nested scopes each set 31 variables, each followed by an array, so each scope
        // freezes a layer per variable. The innermost array's items read a variable that is never
        // set, so each of those lookups probes every layer down the chain.
        let pairs = |level: usize| -> Vec<String> {
            (0..31)
                .flat_map(|i| {
                    [
                        format!("{{ name = \"L{level}_v{i}\", kind = \"u8\" }}"),
                        format!(
                            "{{ name = \"L{level}_a{i}\", kind = \"array\", count = 1, item_fields = [ {{ name = \"x\", kind = \"u8\", restore_cursor = true }} ] }}"
                        ),
                    ]
                })
                .collect()
        };
        let unset = "z".repeat(256);
        let dead: Vec<String> = (0..7)
            .map(|i| format!("{{ name = \"d{i}\", kind = \"u8\", offset_from = \"{unset}\" }}"))
            .collect();
        let mut level2 = pairs(2);
        level2.push(format!(
            "{{ name = \"M\", kind = \"array\", count = 100, item_fields = [ {{ name = \"k\", kind = \"u8\" }}, {} ] }}",
            dead.join(", ")
        ));
        let mut level1 = pairs(1);
        level1.push(format!(
            "{{ name = \"Q1\", kind = \"array\", count = 1, item_fields = [ {} ] }}",
            level2.join(", ")
        ));
        let mut level0 = pairs(0);
        level0.push(format!(
            "{{ name = \"Q0\", kind = \"array\", count = 1, item_fields = [ {} ] }}",
            level1.join(", ")
        ));
        let spec = SchemaSpec::from_toml(&format!(
            "name = \"Chain\"\nid = \"chain\"\nfields = [\n{}\n]\n",
            level0.join(",\n")
        ))
        .unwrap();
        let src = SliceSource::from(vec![1u8; 4096]);

        VAR_LOOKUPS.with(|n| n.set(0));
        LAYER_PROBES.with(|n| n.set(0));
        // Open, then click down to M as the GUI would.
        let mut doc = ParsedDocument::parse_with_schema(&src, ParseLimits::default(), &spec);
        for path in ["Q0", "Q0/*/Q1", "Q0/*/Q1/*/M"] {
            let id = nodes_at(&doc.roots, path)[0].id;
            assert!(doc.expand_node(&src, id), "{path}");
        }
        let lookups = VAR_LOOKUPS.with(std::cell::Cell::get);
        let probes = LAYER_PROBES.with(std::cell::Cell::get);
        // M's 700 unset lookups run when opening (measuring Q0), on each click above M
        // (measuring the arrays the expanded item declares) and when showing M.
        assert!(lookups >= 4 * 700, "{lookups} lookups");
        // Each scope keeps at most log2(31) + 1 = 5 own layers (31 variables merge into layers
        // of 16, 8, 4, 2 and 1), so no lookup probes more than 15. With a frozen layer per
        // variable it was 93.
        assert!(
            probes <= 15 * lookups,
            "{probes} layer probes for {lookups} lookups"
        );

        // M's items still show `k` and skip the fields placed by the unset variable.
        let m = nodes_at(&doc.roots, "Q0/*/Q1/*/M")[0];
        assert_eq!(m.summary, "100 items");
        assert_eq!(m.children.len(), 100);
        assert!(m.children.iter().all(|item| item.children.len() == 1));
    }
}
