use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use nybble_core::{EditMode, Endianness, format_hex_lower, sha256_bytes};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use tempfile::NamedTempFile;

use crate::hex_grid::{BookmarkColor, HexFontSize, TextEncoding};
use crate::theme::ThemeMode;

const MAX_RECENT_FILES: usize = 8;

/// Serializable mirror of [`nybble_core::Endianness`] for `config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigEndianness {
    #[default]
    Little,
    Big,
}

impl From<Endianness> for ConfigEndianness {
    fn from(value: Endianness) -> Self {
        match value {
            Endianness::Little => Self::Little,
            Endianness::Big => Self::Big,
        }
    }
}

impl From<ConfigEndianness> for Endianness {
    fn from(value: ConfigEndianness) -> Self {
        match value {
            ConfigEndianness::Little => Self::Little,
            ConfigEndianness::Big => Self::Big,
        }
    }
}

/// Serializable mirror of [`EditMode`] for `config.toml`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ConfigEditMode {
    #[default]
    Overwrite,
    Insert,
}

impl From<EditMode> for ConfigEditMode {
    fn from(value: EditMode) -> Self {
        match value {
            EditMode::Overwrite => Self::Overwrite,
            EditMode::Insert => Self::Insert,
        }
    }
}

impl From<ConfigEditMode> for EditMode {
    fn from(value: ConfigEditMode) -> Self {
        match value {
            ConfigEditMode::Overwrite => Self::Overwrite,
            ConfigEditMode::Insert => Self::Insert,
        }
    }
}

/// Resource budget preset controlling per-tab page cache, undo depth, auto-scan caps, and the
/// builds that Watch Mode keeps in memory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemoryProfile {
    Low,
    #[default]
    Balanced,
    High,
}

impl MemoryProfile {
    pub const ALL: &'static [Self] = &[Self::Low, Self::Balanced, Self::High];

    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "Low (4 MiB/tab)",
            Self::Balanced => "Balanced (16 MiB/tab)",
            Self::High => "High (64 MiB/tab)",
        }
    }

    pub fn summary(self) -> &'static str {
        match self {
            Self::Low => {
                "4 MiB page cache/tab, 100 undo steps/tab, 8 MiB auto-stats & watch-delta cap (2 builds kept/tab)"
            }
            Self::Balanced => {
                "16 MiB page cache/tab, 1,000 undo steps/tab, 64 MiB auto-stats, 32 MiB watch-delta (2 builds kept/tab)"
            }
            Self::High => {
                "64 MiB page cache/tab, unlimited undo, 128 MiB auto-stats, 64 MiB watch-delta (2 builds kept/tab)"
            }
        }
    }

    pub fn page_cache_bytes(self) -> usize {
        match self {
            Self::Low => 4 * 1024 * 1024,
            Self::Balanced => 16 * 1024 * 1024,
            Self::High => 64 * 1024 * 1024,
        }
    }

    pub fn max_undo_steps(self) -> Option<usize> {
        match self {
            Self::Low => Some(100),
            Self::Balanced => Some(1_000),
            Self::High => None,
        }
    }

    pub fn max_auto_stats_bytes(self) -> u64 {
        match self {
            Self::Low => 8 * 1024 * 1024,
            Self::Balanced => 64 * 1024 * 1024,
            Self::High => 128 * 1024 * 1024,
        }
    }

    /// The longest build of a watched file that is compared with the next one. Up to this length,
    /// the shown and the previous build of each watched tab are kept in memory, besides the page
    /// cache.
    pub fn max_watch_delta_bytes(self) -> u64 {
        match self {
            Self::Low => 8 * 1024 * 1024,
            Self::Balanced => 32 * 1024 * 1024,
            Self::High => 64 * 1024 * 1024,
        }
    }
}

fn default_true() -> bool {
    true
}

fn default_watch_poll_ms() -> u64 {
    600
}

fn default_bytes_per_row() -> usize {
    16
}

fn default_byte_group() -> usize {
    1
}

fn default_bookmark_len() -> u64 {
    1
}

/// Persistent byte/range bookmark with optional label and color accent.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bookmark {
    pub offset: u64,
    #[serde(default = "default_bookmark_len")]
    pub length: u64,
    pub label: String,
    #[serde(default)]
    pub color: BookmarkColor,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct BookmarkStore {
    #[serde(default)]
    bookmarks: Vec<Bookmark>,
}

/// Persistent user configuration loaded from `<config_dir>/config.toml`.
///
/// Every setting must stay optional (container-level `serde(default)`): loading relies on it to
/// drop one bad setting without discarding the others (see [`AppConfig::load_from_dir`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct AppConfig {
    #[serde(default)]
    pub theme: ThemeMode,
    #[serde(default = "default_bytes_per_row")]
    pub bytes_per_row: usize,
    #[serde(default = "default_byte_group")]
    pub byte_group: usize,
    #[serde(default)]
    pub decimal_offsets: bool,
    #[serde(default)]
    pub text_encoding: TextEncoding,
    #[serde(default)]
    pub endianness: ConfigEndianness,
    #[serde(default)]
    pub lowercase_hex: bool,
    #[serde(default = "default_true")]
    pub dim_null_bytes: bool,
    #[serde(default = "default_true")]
    pub show_structure_tints: bool,
    #[serde(default = "default_true")]
    pub show_text_column: bool,
    #[serde(default)]
    pub font_size: HexFontSize,
    #[serde(default)]
    pub default_read_only: bool,
    #[serde(default)]
    pub default_edit_mode: ConfigEditMode,
    #[serde(default = "default_true")]
    pub pre_save_integrity_check: bool,
    #[serde(default)]
    pub restore_last_session: bool,
    #[serde(default = "default_watch_poll_ms")]
    pub watch_poll_ms: u64,
    #[serde(default)]
    pub memory_profile: MemoryProfile,
    #[serde(default)]
    pub recent_files: Vec<PathBuf>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            theme: ThemeMode::Dark,
            bytes_per_row: default_bytes_per_row(),
            byte_group: default_byte_group(),
            decimal_offsets: false,
            text_encoding: TextEncoding::Ascii,
            endianness: ConfigEndianness::Little,
            lowercase_hex: false,
            dim_null_bytes: true,
            show_structure_tints: true,
            show_text_column: true,
            font_size: HexFontSize::Normal,
            default_read_only: false,
            default_edit_mode: ConfigEditMode::Overwrite,
            pre_save_integrity_check: true,
            restore_last_session: false,
            watch_poll_ms: default_watch_poll_ms(),
            memory_profile: MemoryProfile::Balanced,
            recent_files: Vec::new(),
        }
    }
}

impl AppConfig {
    /// Loads `<dir>/config.toml`. A setting that does not parse (a typo, or a value written by a
    /// newer Nybble) falls back to its default without discarding the other settings; the file is
    /// then copied aside first (see [`load_settings_file`]) and the problem is reported in
    /// [`Loaded::warning`].
    pub fn load_from_dir(dir: &Path) -> Loaded<Self> {
        let mut loaded =
            load_settings_file(&dir.join("config.toml"), "Settings file", parse_config);
        let cfg = &mut loaded.value;
        if !matches!(cfg.bytes_per_row, 8 | 16 | 32) {
            cfg.bytes_per_row = 16;
        }
        if !matches!(cfg.byte_group, 1 | 2 | 4 | 8) {
            cfg.byte_group = 1;
        }
        if !matches!(cfg.watch_poll_ms, 300 | 600 | 1500) {
            cfg.watch_poll_ms = default_watch_poll_ms();
        }
        cfg.recent_files.truncate(MAX_RECENT_FILES);
        loaded
    }

    /// Atomically writes `<dir>/config.toml`. Refuses (with an error) to replace an existing file
    /// that does not parse cleanly unless a copy of it could be kept.
    pub fn save_to_dir(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
        keep_copy_before_replacing(&dir.join("config.toml"), parse_config)?;
        let content =
            toml::to_string_pretty(self).map_err(|e| std::io::Error::other(e.to_string()))?;
        let mut temp = NamedTempFile::new_in(dir)?;
        temp.write_all(content.as_bytes())?;
        temp.as_file().sync_all()?;
        nybble_core::persist_temp_file(temp, &dir.join("config.toml"))?;
        Ok(())
    }

    pub fn record_recent(&mut self, path: &Path) {
        let normalized = if path.is_relative() {
            std::fs::canonicalize(path).unwrap_or_else(|_| {
                std::env::current_dir()
                    .map(|cwd| cwd.join(path))
                    .unwrap_or_else(|_| path.to_path_buf())
            })
        } else {
            path.to_path_buf()
        };
        self.recent_files.retain(|p| p != &normalized);
        self.recent_files.insert(0, normalized);
        self.recent_files.truncate(MAX_RECENT_FILES);
    }
}

/// A value read from a settings file that may have been hand-edited or written by another Nybble
/// version.
#[derive(Debug)]
pub struct Loaded<T> {
    pub value: T,
    /// What was wrong with the file and where its original content was kept, for the status bar.
    /// `None` when the file was valid or absent.
    pub warning: Option<String>,
}

/// Parses a settings file, salvaging what it can; the `Option` describes what had to be dropped.
type SettingsParser<T> = fn(&str) -> (T, Option<String>);

/// Reads the settings file at `path` with `parse`. When `parse` had to drop something, the file is
/// first copied aside (see [`keep_invalid_copy`]) so that the next save cannot silently destroy
/// settings this version did not understand. An absent file yields the defaults without a warning.
/// `what` names the file in the warning, e.g. "Settings file".
fn load_settings_file<T: Default>(path: &Path, what: &str, parse: SettingsParser<T>) -> Loaded<T> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Loaded {
                value: T::default(),
                warning: None,
            };
        }
        Err(err) => {
            return Loaded {
                value: T::default(),
                warning: Some(format!(
                    "{what} {}: could not be read ({err}); defaults used, and the file will not be overwritten",
                    path.display()
                )),
            };
        }
    };
    let (value, problem) = match std::str::from_utf8(&bytes) {
        Ok(raw) => parse(raw),
        Err(_) => (
            T::default(),
            Some("not UTF-8 text; defaults used".to_owned()),
        ),
    };
    let warning = problem.map(|problem| match keep_invalid_copy(path, &bytes) {
        Ok(copy) => format!(
            "{what} {}: {problem}. Original kept as {}",
            path.display(),
            copy.display()
        ),
        Err(err) => format!(
            "{what} {}: {problem}. No copy could be kept ({err}), so the file will not be overwritten",
            path.display()
        ),
    });
    Loaded { value, warning }
}

/// Must be called before `path` is replaced or removed: when its current content does not parse
/// cleanly with `parse`, a copy is kept first. Fails when the file cannot be read or copied; the
/// caller must then leave it alone.
fn keep_copy_before_replacing<T>(path: &Path, parse: SettingsParser<T>) -> std::io::Result<()> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err),
    };
    let clean = std::str::from_utf8(&bytes).is_ok_and(|raw| parse(raw).1.is_none());
    if !clean {
        keep_invalid_copy(path, &bytes)?;
    }
    Ok(())
}

/// Most copies [`keep_invalid_copy`] keeps of one settings file. Without a limit they pile up when
/// two Nybble versions share a config directory: each launch of the older one makes a new copy.
const MAX_INVALID_COPIES: usize = 5;

/// Writes `bytes`, the current content of `path`, to `<path>.invalid-<unix seconds>` and returns
/// that path. An earlier copy with the same content is reused instead, so a file that stays
/// broken across launches is copied once. Of the other copies, the oldest are deleted so that at
/// most [`MAX_INVALID_COPIES`] remain; only names this function writes are ever deleted. A copy
/// stamped later than now (made while the clock was ahead) counts as the oldest, so that it cannot
/// outlive the copies made since.
fn keep_invalid_copy(path: &Path, bytes: &[u8]) -> std::io::Result<PathBuf> {
    keep_aside(path, KeepFrom::Bytes(bytes))
}

/// Moves the file at `path` aside, to the name [`keep_invalid_copy`] would give a copy of it, and
/// returns its new path; earlier copies are pruned the same way. The file is renamed, not read,
/// so it may have any size. Fails, leaving the file where it is, when it cannot be renamed.
pub fn move_aside(path: &Path) -> std::io::Result<PathBuf> {
    keep_aside(path, KeepFrom::File)
}

/// How [`keep_aside`] keeps a file.
enum KeepFrom<'a> {
    /// A copy of these bytes, the file's current content; an identical earlier copy is reused.
    Bytes(&'a [u8]),
    /// The file itself, renamed.
    File,
}

/// Keeps the file at `path` under a free name `<path>.invalid-<unix seconds>[-<attempt>]`, then
/// prunes the earlier copies (see [`keep_invalid_copy`]).
fn keep_aside(path: &Path, from: KeepFrom<'_>) -> std::io::Result<PathBuf> {
    let dir = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let name = path
        .file_name()
        .ok_or_else(|| std::io::Error::other("settings path has no file name"))?;
    let prefix = format!("{}.invalid-", name.to_string_lossy());
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    // Copies kept earlier, oldest first: `false` (stamped in the future) sorts before `true`.
    let mut earlier: Vec<((bool, u64, u32), PathBuf)> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let (copy_secs, attempt) = invalid_copy_stamp(&prefix, entry.file_name().to_str()?)?;
            Some(((copy_secs <= secs, copy_secs, attempt), entry.path()))
        })
        .collect();
    earlier.sort();
    let same = match from {
        KeepFrom::Bytes(bytes) => earlier
            .iter()
            .position(|(_, copy)| std::fs::read(copy).is_ok_and(|existing| existing == bytes)),
        KeepFrom::File => None,
    };
    let copy = match same {
        Some(index) => earlier.remove(index).1,
        None => {
            // After the copies made in the same second, so that names keep sorting oldest first.
            let first_attempt = earlier
                .iter()
                .filter(|((_, copy_secs, _), _)| *copy_secs == secs)
                .map(|((_, _, attempt), _)| attempt.saturating_add(1))
                .max()
                .unwrap_or(0);
            match from {
                KeepFrom::Bytes(bytes) => {
                    write_invalid_copy(dir, &prefix, secs, first_attempt, bytes)?
                }
                KeepFrom::File => {
                    rename_to_free_copy_name(path, dir, &prefix, secs, first_attempt)?
                }
            }
        }
    };
    let excess = (earlier.len() + 1).saturating_sub(MAX_INVALID_COPIES);
    for (_, old) in earlier.drain(..excess) {
        let _ = std::fs::remove_file(old);
    }
    Ok(copy)
}

/// The name of attempt `attempt` at a copy stamped `secs`: `<prefix><secs>` for attempt 0, else
/// `<prefix><secs>-<attempt>`.
fn invalid_copy_path(dir: &Path, prefix: &str, secs: u64, attempt: u32) -> PathBuf {
    match attempt {
        0 => dir.join(format!("{prefix}{secs}")),
        n => dir.join(format!("{prefix}{secs}-{n}")),
    }
}

/// Writes `bytes` to the first free name [`invalid_copy_path`] gives in `dir`, trying attempts from
/// `first_attempt` on, and returns its path.
fn write_invalid_copy(
    dir: &Path,
    prefix: &str,
    secs: u64,
    first_attempt: u32,
    bytes: &[u8],
) -> std::io::Result<PathBuf> {
    let mut temp = NamedTempFile::new_in(dir)?;
    temp.write_all(bytes)?;
    temp.as_file().sync_all()?;
    for attempt in first_attempt..first_attempt.saturating_add(100) {
        let copy = invalid_copy_path(dir, prefix, secs, attempt);
        match temp.persist_noclobber(&copy) {
            Ok(_) => return Ok(copy),
            Err(err) if err.error.kind() == ErrorKind::AlreadyExists => temp = err.file,
            Err(err) => return Err(err.error),
        }
    }
    Err(too_many_copies())
}

/// Renames `path` to the first name [`invalid_copy_path`] gives in `dir` that is not taken, trying
/// attempts from `first_attempt` on, and returns that name. A rename would replace a file that
/// has the name, so names in use are skipped; only Nybble creates such names.
fn rename_to_free_copy_name(
    path: &Path,
    dir: &Path,
    prefix: &str,
    secs: u64,
    first_attempt: u32,
) -> std::io::Result<PathBuf> {
    for attempt in first_attempt..first_attempt.saturating_add(100) {
        let copy = invalid_copy_path(dir, prefix, secs, attempt);
        match std::fs::symlink_metadata(&copy) {
            Ok(_) => {}
            Err(err) if err.kind() == ErrorKind::NotFound => {
                std::fs::rename(path, &copy)?;
                return Ok(copy);
            }
            Err(err) => return Err(err),
        }
    }
    Err(too_many_copies())
}

fn too_many_copies() -> std::io::Error {
    std::io::Error::new(
        ErrorKind::AlreadyExists,
        "too many copies of this file were already kept",
    )
}

/// The `(seconds, attempt)` stamp of `file_name` when it is exactly a name [`invalid_copy_path`]
/// gives a copy for `prefix`: `<prefix><seconds>` (attempt 0) or `<prefix><seconds>-<attempt>`
/// with `attempt >= 1`, both decimal as `format!` writes them. `None` for any other name.
fn invalid_copy_stamp(prefix: &str, file_name: &str) -> Option<(u64, u32)> {
    // Comparing with the formatted value rejects signs, leading zeros and empty digits.
    fn decimal<N: std::str::FromStr + ToString>(digits: &str) -> Option<N> {
        digits.parse::<N>().ok().filter(|n| n.to_string() == digits)
    }
    let stamp = file_name.strip_prefix(prefix)?;
    match stamp.split_once('-') {
        None => Some((decimal(stamp)?, 0)),
        Some((secs, attempt)) => Some((decimal(secs)?, decimal(attempt).filter(|&n| n > 0)?)),
    }
}

/// Parses `config.toml`. Settings are independent, so each one that is valid on its own is kept
/// and only the invalid ones fall back to their defaults. Settings this version does not know
/// (e.g. from a newer Nybble) are reported too, because saving drops them.
fn parse_config(raw: &str) -> (AppConfig, Option<String>) {
    let strict = match toml::from_str::<AppConfig>(raw) {
        Ok(cfg) => {
            let unknown = describe_unknown_keys(raw, &cfg);
            return (cfg, unknown);
        }
        Err(err) => err,
    };
    let Ok(table) = toml::from_str::<toml::Table>(raw) else {
        let detail = describe_toml_error(raw, &strict);
        return (
            AppConfig::default(),
            Some(format!("not valid TOML ({detail}); defaults used")),
        );
    };
    let (cfg, rejected) = match from_table_lenient::<AppConfig>(table, &[]) {
        Ok(salvaged) => salvaged,
        Err(_) => {
            let detail = describe_toml_error(raw, &strict);
            return (
                AppConfig::default(),
                Some(format!("{detail}; defaults used")),
            );
        }
    };
    let problem = match rejected.as_slice() {
        [] => describe_toml_error(raw, &strict),
        [(key, err)] => format!("invalid value reset to its default: {key} ({err})"),
        [(first_key, first_err), ..] => {
            let keys: Vec<&str> = rejected.iter().map(|(key, _)| key.as_str()).collect();
            format!(
                "invalid values reset to their defaults: {} ({first_key}: {first_err})",
                keys.join(", ")
            )
        }
    };
    // Keys this version does not know are dropped by the next save too.
    let problem = match describe_unknown_keys(raw, &cfg) {
        Some(unknown) => format!("{problem}; {unknown}"),
        None => problem,
    };
    (cfg, Some(problem))
}

/// Parses a bookmark store. Each bookmark that is valid on its own is kept, with invalid optional
/// fields (`length`, `color`) reset to their defaults; entries without a usable `offset` and
/// `label` are dropped. Fields this version does not know are reported, because saving drops them.
fn parse_bookmark_store(raw: &str) -> (Vec<Bookmark>, Option<String>) {
    let strict = match toml::from_str::<BookmarkStore>(raw) {
        Ok(store) => {
            let unknown = describe_unknown_keys(raw, &store);
            return (store.bookmarks, unknown);
        }
        Err(err) => err,
    };
    let mut file = toml::from_str::<toml::Table>(raw).ok();
    let entries = match file.as_mut().and_then(|table| table.remove("bookmarks")) {
        Some(toml::Value::Array(entries)) => entries,
        _ => {
            let detail = describe_toml_error(raw, &strict);
            return (Vec::new(), Some(format!("{detail}; no bookmarks loaded")));
        }
    };
    let total = entries.len();
    let mut bookmarks = Vec::with_capacity(total);
    // The entries kept, as written in the file, for naming the fields this version does not know.
    let mut kept_entries = Vec::with_capacity(total);
    let mut damaged = 0usize;
    let mut first_problem = None;
    for entry in entries {
        let outcome = match entry {
            toml::Value::Table(table) => {
                let original = toml::Value::Table(table.clone());
                from_table_lenient::<Bookmark>(table, &["offset", "label"])
                    .map(|salvaged| (salvaged, original))
                    .map_err(|err| err.message().to_owned())
            }
            other => Err(format!("expected a table, found {}", other.type_str())),
        };
        match outcome {
            Ok(((bookmark, rejected), original)) => {
                if let Some((key, err)) = rejected.first() {
                    damaged += 1;
                    first_problem.get_or_insert_with(|| format!("{key}: {err}"));
                }
                bookmarks.push(bookmark);
                kept_entries.push(original);
            }
            Err(err) => {
                damaged += 1;
                first_problem.get_or_insert(err);
            }
        }
    }
    let detail = first_problem.unwrap_or_else(|| describe_toml_error(raw, &strict));
    let kept = bookmarks.len();
    let mut problem =
        format!("{damaged} of {total} bookmark(s) had invalid data ({detail}); kept {kept}");
    // Fields this version does not know are dropped by the next save too.
    if let Some(mut file) = file {
        file.insert("bookmarks".to_owned(), toml::Value::Array(kept_entries));
        let store = BookmarkStore {
            bookmarks: bookmarks.clone(),
        };
        if let Some(unknown) = describe_unknown_keys_in(&file, &store) {
            problem = format!("{problem}; {unknown}");
        }
    }
    (bookmarks, Some(problem))
}

/// Deserializes `table` as `T`, leaving out each entry that `T` rejects so that it takes its serde
/// default, and returns `(key, error)` for every entry left out. `required` names the fields
/// without a default: they are never left out, and `Err` is returned when they alone do not form
/// a valid `T`.
fn from_table_lenient<T: DeserializeOwned>(
    table: toml::Table,
    required: &[&str],
) -> Result<(T, Vec<(String, String)>), toml::de::Error> {
    if let Ok(value) = table.clone().try_into::<T>() {
        return Ok((value, Vec::new()));
    }
    let mut base = toml::Table::new();
    let mut optional = Vec::new();
    for (key, value) in table {
        if required.contains(&key.as_str()) {
            base.insert(key, value);
        } else {
            optional.push((key, value));
        }
    }
    base.clone().try_into::<T>()?;
    let mut kept = base.clone();
    let mut rejected = Vec::new();
    for (key, value) in optional {
        let mut probe = base.clone();
        probe.insert(key.clone(), value.clone());
        match probe.try_into::<T>() {
            Ok(_) => {
                kept.insert(key, value);
            }
            Err(err) => rejected.push((key, err.message().to_owned())),
        }
    }
    kept.try_into::<T>().map(|value| (value, rejected))
}

/// Lists the keys of `raw` that are missing once `parsed`, the value read from it, is serialized
/// again: data this version ignores, which saving would drop. `None` when nothing would be lost.
fn describe_unknown_keys<T: Serialize>(raw: &str, parsed: &T) -> Option<String> {
    let file = toml::from_str::<toml::Table>(raw).ok()?;
    describe_unknown_keys_in(&file, parsed)
}

/// [`describe_unknown_keys`] for a file already parsed as `file`.
fn describe_unknown_keys_in<T: Serialize>(file: &toml::Table, parsed: &T) -> Option<String> {
    const SHOWN: usize = 5;
    let written = toml::Table::try_from(parsed).ok()?;
    let mut unknown = std::collections::BTreeSet::new();
    collect_unknown_keys(file, &written, "", &mut unknown);
    if unknown.is_empty() {
        return None;
    }
    let count = unknown.len();
    let mut names: Vec<String> = unknown.into_iter().take(SHOWN).collect();
    if count > SHOWN {
        names.push(format!("and {} more", count - SHOWN));
    }
    Some(format!(
        "unknown to this version, not kept when saved: {}",
        names.join(", ")
    ))
}

/// Adds to `unknown` the dotted names of the keys of `file` that `written` lacks. Arrays of tables
/// are compared entry by entry, so `written` must hold every entry of `file`, in order.
fn collect_unknown_keys(
    file: &toml::Table,
    written: &toml::Table,
    prefix: &str,
    unknown: &mut std::collections::BTreeSet<String>,
) {
    for (key, value) in file {
        let name = format!("{prefix}{key}");
        match (value, written.get(key)) {
            (_, None) => {
                unknown.insert(name);
            }
            (toml::Value::Table(file), Some(toml::Value::Table(written))) => {
                collect_unknown_keys(file, written, &format!("{name}."), unknown);
            }
            (toml::Value::Array(file), Some(toml::Value::Array(written))) => {
                for pair in file.iter().zip(written) {
                    if let (toml::Value::Table(file), toml::Value::Table(written)) = pair {
                        collect_unknown_keys(file, written, &format!("{name}[]."), unknown);
                    }
                }
            }
            _ => {}
        }
    }
}

/// Formats a TOML error as `line N: message`, short enough for the status bar.
fn describe_toml_error(raw: &str, err: &toml::de::Error) -> String {
    match err.span() {
        Some(span) => {
            let before = &raw.as_bytes()[..span.start.min(raw.len())];
            let line = before.iter().filter(|&&b| b == b'\n').count() + 1;
            format!("line {line}: {}", err.message())
        }
        None => err.message().to_owned(),
    }
}

pub fn default_config_dir() -> Option<PathBuf> {
    if let Some(override_dir) = std::env::var_os("NYBBLE_CONFIG_DIR").filter(|s| !s.is_empty()) {
        return Some(PathBuf::from(override_dir));
    }

    #[cfg(windows)]
    {
        std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("nybble"))
    }
    #[cfg(not(windows))]
    {
        if let Some(xdg) = std::env::var_os("XDG_CONFIG_HOME").filter(|s| !s.is_empty()) {
            return Some(PathBuf::from(xdg).join("nybble"));
        }
        std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config").join("nybble"))
    }
}

pub fn user_schemas_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("schemas")
}

pub fn bookmarks_dir(config_dir: &Path) -> PathBuf {
    config_dir.join("bookmarks")
}

pub fn last_session_path(config_dir: &Path) -> PathBuf {
    config_dir.join("last-session.nybble-workspace.toml")
}

pub fn bookmark_store_path(config_dir: &Path, file_path: &Path) -> PathBuf {
    let canonical = std::fs::canonicalize(file_path).unwrap_or_else(|_| file_path.to_path_buf());
    let hash = sha256_bytes(canonical.to_string_lossy().as_bytes());
    let key = &format_hex_lower(&hash)[..16];
    bookmarks_dir(config_dir).join(format!("{key}.toml"))
}

/// Loads the bookmarks stored for `file_path`. Unreadable entries are skipped (or their invalid
/// optional fields reset) instead of discarding the whole store; the store is then copied aside
/// first and the problem is reported in [`Loaded::warning`].
pub fn load_file_bookmarks(config_dir: &Path, file_path: &Path) -> Loaded<Vec<Bookmark>> {
    let path = bookmark_store_path(config_dir, file_path);
    let mut loaded = load_settings_file(&path, "Bookmark store", parse_bookmark_store);
    let bookmarks = &mut loaded.value;
    for bm in bookmarks.iter_mut() {
        bm.length = bm.length.max(1);
    }
    bookmarks.sort_by_key(|b| b.offset);
    bookmarks.dedup_by_key(|b| b.offset);
    loaded
}

/// Replaces (or, for an empty list, removes) the bookmark store of `file_path`. Refuses (with an
/// error) to touch an existing store that does not parse cleanly unless a copy of it could be kept.
pub fn save_file_bookmarks(
    config_dir: &Path,
    file_path: &Path,
    bookmarks: &[Bookmark],
) -> std::io::Result<()> {
    let dest = bookmark_store_path(config_dir, file_path);
    keep_copy_before_replacing(&dest, parse_bookmark_store)?;
    if bookmarks.is_empty() {
        if dest.exists() {
            let _ = std::fs::remove_file(dest);
        }
        return Ok(());
    }
    let dir = bookmarks_dir(config_dir);
    std::fs::create_dir_all(&dir)?;
    let store = BookmarkStore {
        bookmarks: bookmarks.to_vec(),
    };
    let content =
        toml::to_string_pretty(&store).map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut temp = NamedTempFile::new_in(&dir)?;
    temp.write_all(content.as_bytes())?;
    temp.as_file().sync_all()?;
    nybble_core::persist_temp_file(temp, &dest)?;
    Ok(())
}

/// Serializable tab entry inside a portable `.nybble-workspace.toml` snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceTab {
    pub path: PathBuf,
    /// Missing means read-only: a workspace someone else wrote opens a file writable only when it
    /// says so explicitly (Nybble always writes this field).
    #[serde(default = "default_true")]
    pub read_only: bool,
    #[serde(default)]
    pub cursor: u64,
    #[serde(default)]
    pub top_row: u64,
    #[serde(default)]
    pub base_address: u64,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub schema_path: Option<PathBuf>,
    #[serde(default)]
    pub diff_path: Option<PathBuf>,
    #[serde(default)]
    pub bookmarks: Vec<Bookmark>,
}

fn default_workspace_version() -> u32 {
    1
}

/// Largest workspace file that is read or written, Nybble's own last-session file included.
///
/// Nybble writes at most 205 bytes per tab plus its paths, and 108 bytes per bookmark plus its
/// label (with 20-digit numbers; a typical tab or bookmark takes about 150 or 80 bytes in all). A
/// workspace other than the last-session file brings at most 64 open tabs, 1,000 more that it
/// lists but does not open, and [`MAX_WORKSPACE_BOOKMARKS`] bookmarks: with 200 bytes of paths per
/// tab and 40-byte labels that is 1.82 MiB (typically about half), so such a workspace can be
/// saved again. One whose text would still be larger (longer paths or labels, or a last-session
/// file with more tabs and bookmarks) is not written at all (see [`WorkspaceFile::save_to_path`]):
/// Nybble never writes a workspace it cannot read. Nor does it open one it could not save again,
/// though the file itself is within the limit (Nybble writes absolute paths, and escapes some
/// characters at more length than a file may): saving the workspace with the bookmarks stored for
/// its files, or with the user's own changes, may still be refused. The limit also bounds
/// parsing, which keeps the whole document in memory, at up to about 80 times its size for a
/// crafted file.
pub const MAX_WORKSPACE_FILE_BYTES: u64 = 2 * 1024 * 1024;

/// Most bookmarks a workspace brings over all its tabs (see [`WorkspaceBookmarkBudget`]). Besides
/// bounding what saving the workspace again writes, it bounds the bookmarks of the active tab,
/// which are walked on every redraw of the grid.
pub const MAX_WORKSPACE_BOOKMARKS: usize = 10_000;

/// Takes the bookmarks of a workspace's tabs, at most [`MAX_WORKSPACE_BOOKMARKS`] in all: each tab,
/// in the order the workspace lists them, keeps its bookmarks with the lowest offsets until that
/// many are kept. Only bookmarks taken from the workspace file count: those of a tab whose file
/// cannot be opened, or that shows the bookmarks stored for its file instead, are not taken; the
/// entries kept without being opened take theirs after the opened tabs.
#[derive(Debug)]
pub struct WorkspaceBookmarkBudget {
    left: usize,
    dropped: usize,
}

impl Default for WorkspaceBookmarkBudget {
    fn default() -> Self {
        Self {
            left: MAX_WORKSPACE_BOOKMARKS,
            dropped: 0,
        }
    }
}

impl WorkspaceBookmarkBudget {
    /// Takes the next tab's bookmarks, sorted by offset as [`WorkspaceFile::load_from_path`] leaves
    /// them: those beyond the budget are dropped.
    pub fn take(&mut self, bookmarks: &mut Vec<Bookmark>) {
        let kept = bookmarks.len().min(self.left);
        self.dropped += bookmarks.len() - kept;
        bookmarks.truncate(kept);
        self.left -= kept;
    }

    /// For the status bar: how many bookmarks were dropped, if any.
    pub fn note(&self) -> Option<String> {
        (self.dropped > 0).then(|| {
            format!(
                "{} bookmark(s) not loaded: a workspace keeps at most {MAX_WORKSPACE_BOOKMARKS}",
                self.dropped
            )
        })
    }
}

/// Portable multi-tab analysis workspace persisted in `.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkspaceFile {
    #[serde(default = "default_workspace_version")]
    pub version: u32,
    #[serde(default)]
    pub active_tab: usize,
    #[serde(default)]
    pub tabs: Vec<WorkspaceTab>,
}

impl WorkspaceFile {
    /// Reads the workspace file at `path`, refusing one larger than [`MAX_WORKSPACE_FILE_BYTES`]
    /// before reading it. Each tab's bookmarks are sorted by offset, one per offset; how many of
    /// them a workspace brings is up to a [`WorkspaceBookmarkBudget`].
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = read_workspace_text(path)
            .map_err(|e| format!("failed to read workspace {}: {e}", path.display()))?;
        let mut ws: Self = toml::from_str(&raw).map_err(|e| {
            // For the status bar: the full error quotes the offending line, which can be
            // megabytes long, and some messages quote the offending value.
            const SHOWN: usize = 200;
            let detail = describe_toml_error(&raw, &e);
            let shown: String = detail.chars().take(SHOWN).collect();
            let more = if shown.len() < detail.len() {
                "..."
            } else {
                ""
            };
            format!("invalid workspace {}: {shown}{more}", path.display())
        })?;
        for tab in &mut ws.tabs {
            for bm in &mut tab.bookmarks {
                bm.length = bm.length.max(1);
            }
            tab.bookmarks.sort_by_key(|b| b.offset);
            tab.bookmarks.dedup_by_key(|b| b.offset);
        }
        Ok(ws)
    }

    /// Fails, without reading the file, when [`Self::load_from_path`] would refuse `path` as too
    /// large. `Err` is the message to show.
    pub fn check_size(path: &Path) -> Result<(), String> {
        check_workspace_size(path)
            .map_err(|e| format!("failed to read workspace {}: {e}", path.display()))
    }

    /// The text [`Self::save_to_path`] writes. Fails when it would be larger than
    /// [`MAX_WORKSPACE_FILE_BYTES`]: [`Self::load_from_path`] would refuse it.
    pub fn to_text(&self) -> Result<String, WorkspaceSaveError> {
        let content = toml::to_string_pretty(self)
            .map_err(|e| WorkspaceSaveError::Failed(format!("workspace serialize error: {e}")))?;
        if content.len() as u64 > MAX_WORKSPACE_FILE_BYTES {
            return Err(WorkspaceSaveError::TooLarge {
                tabs: self.tabs.len(),
                bookmarks: self.tabs.iter().map(|tab| tab.bookmarks.len()).sum(),
            });
        }
        Ok(content)
    }

    /// Atomically writes the workspace to a file of the user's choosing; a new file gets the
    /// usual mode for new files (`0o666` limited by the umask on Unix). Writes nothing, and
    /// leaves any file at `path` as it was, when the text would be larger than
    /// [`MAX_WORKSPACE_FILE_BYTES`]: [`Self::load_from_path`] would refuse it, so Nybble never
    /// writes a workspace it cannot read.
    pub fn save_to_path(&self, path: &Path) -> Result<(), WorkspaceSaveError> {
        self.write_to_path(path, nybble_core::document::NewFileMode::Shared)
    }

    /// Saves the workspace like [`WorkspaceFile::save_to_path`], except that a new file is
    /// readable by its owner only; for the session file kept in the configuration directory.
    pub fn save_private_to_path(&self, path: &Path) -> Result<(), WorkspaceSaveError> {
        self.write_to_path(path, nybble_core::document::NewFileMode::Private)
    }

    fn write_to_path(
        &self,
        path: &Path,
        mode: nybble_core::document::NewFileMode,
    ) -> Result<(), WorkspaceSaveError> {
        let failed = WorkspaceSaveError::Failed;
        let content = self.to_text()?;
        // AtomicFile creates a missing parent directory only after checking the links on the
        // way to `path`.
        let mut temp = nybble_core::document::AtomicFile::create(path, mode)
            .map_err(|e| failed(format!("workspace temp file error: {e}")))?;
        temp.as_file_mut()
            .write_all(content.as_bytes())
            .map_err(|e| failed(format!("workspace write error: {e}")))?;
        temp.commit().map_err(|e| {
            failed(format!(
                "failed to persist workspace {}: {e}",
                path.display()
            ))
        })?;
        Ok(())
    }
}

/// Why [`WorkspaceFile::save_to_path`] wrote nothing.
#[derive(Debug, PartialEq, Eq)]
pub enum WorkspaceSaveError {
    /// The text would be larger than [`MAX_WORKSPACE_FILE_BYTES`]; the counts are the workspace's.
    TooLarge { tabs: usize, bookmarks: usize },
    /// Writing failed; the message says how.
    Failed(String),
}

impl std::fmt::Display for WorkspaceSaveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::TooLarge { tabs, bookmarks } => write!(
                f,
                "it would be {} ({tabs} tab(s), {bookmarks} bookmark(s))",
                too_large_for_a_workspace()
            ),
            Self::Failed(message) => f.write_str(message),
        }
    }
}

/// The text of the workspace file at `path`, which must not be larger than
/// [`MAX_WORKSPACE_FILE_BYTES`]: checked through its metadata before reading, and bounded while
/// reading in case the file grew in between.
fn read_workspace_text(path: &Path) -> std::io::Result<String> {
    check_workspace_size(path)?;
    let mut bytes = Vec::new();
    std::fs::File::open(path)?
        .take(MAX_WORKSPACE_FILE_BYTES + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() as u64 > MAX_WORKSPACE_FILE_BYTES {
        return Err(workspace_too_large());
    }
    String::from_utf8(bytes).map_err(|_| {
        std::io::Error::new(ErrorKind::InvalidData, "stream did not contain valid UTF-8")
    })
}

fn check_workspace_size(path: &Path) -> std::io::Result<()> {
    if std::fs::metadata(path)?.len() > MAX_WORKSPACE_FILE_BYTES {
        return Err(workspace_too_large());
    }
    Ok(())
}

fn workspace_too_large() -> std::io::Error {
    std::io::Error::new(ErrorKind::FileTooLarge, too_large_for_a_workspace())
}

fn too_large_for_a_workspace() -> String {
    format!(
        "larger than {} MiB, the most a workspace file may have",
        MAX_WORKSPACE_FILE_BYTES / (1024 * 1024)
    )
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::{AppConfig, ConfigEndianness, MAX_RECENT_FILES, user_schemas_dir};
    use crate::theme::ThemeMode;

    #[test]
    fn config_roundtrips_sanitizes_and_caps_recent_files() {
        let dir = tempdir().unwrap();
        let mut cfg = AppConfig {
            theme: ThemeMode::HighContrast,
            bytes_per_row: 32,
            byte_group: 4,
            decimal_offsets: true,
            text_encoding: crate::hex_grid::TextEncoding::Latin1,
            endianness: ConfigEndianness::Big,
            font_size: super::HexFontSize::Large,
            restore_last_session: true,
            recent_files: Vec::new(),
            ..AppConfig::default()
        };
        for i in 0..12 {
            cfg.record_recent(&dir.path().join(format!("file_{i}.bin")));
        }
        let fifth = dir.path().join("file_5.bin");
        cfg.record_recent(&fifth);
        assert_eq!(cfg.recent_files.len(), MAX_RECENT_FILES);
        assert_eq!(cfg.recent_files[0], fifth);

        cfg.save_to_dir(dir.path()).unwrap();
        let loaded = AppConfig::load_from_dir(dir.path()).value;
        assert_eq!(loaded, cfg);

        // Invalid bytes_per_row and byte_group get sanitized cleanly
        std::fs::write(
            dir.path().join("config.toml"),
            "bytes_per_row = 999\nbyte_group = 3\n",
        )
        .unwrap();
        let sanitized = AppConfig::load_from_dir(dir.path()).value;
        assert_eq!(sanitized.bytes_per_row, 16);
        assert_eq!(sanitized.byte_group, 1);
        assert_eq!(sanitized.font_size, super::HexFontSize::Normal);
        assert!(!sanitized.restore_last_session);
        assert_eq!(user_schemas_dir(dir.path()), dir.path().join("schemas"));
        assert_eq!(
            super::last_session_path(dir.path()),
            dir.path().join("last-session.nybble-workspace.toml")
        );

        // Per-file persistent colored range bookmarks
        let sample_file = dir.path().join("sample.bin");
        std::fs::write(&sample_file, [1, 2, 3, 4]).unwrap();
        let bms = vec![super::Bookmark {
            offset: 16,
            length: 8,
            label: "Header".to_owned(),
            color: crate::hex_grid::BookmarkColor::Blue,
        }];
        super::save_file_bookmarks(dir.path(), &sample_file, &bms).unwrap();
        assert_eq!(
            super::load_file_bookmarks(dir.path(), &sample_file).value,
            bms
        );
        super::save_file_bookmarks(dir.path(), &sample_file, &[]).unwrap();
        assert!(
            super::load_file_bookmarks(dir.path(), &sample_file)
                .value
                .is_empty()
        );

        // Portable Workspace save/load roundtrip
        let ws = super::WorkspaceFile {
            version: 1,
            active_tab: 0,
            tabs: vec![super::WorkspaceTab {
                path: sample_file.clone(),
                read_only: false,
                cursor: 3,
                top_row: 1,
                base_address: 0x1000,
                format: Some("png".to_owned()),
                schema_path: None,
                diff_path: None,
                bookmarks: bms.clone(),
            }],
        };
        let ws_path = dir.path().join("session.nybble-workspace.toml");
        ws.save_to_path(&ws_path).unwrap();
        let loaded_ws = super::WorkspaceFile::load_from_path(&ws_path).unwrap();
        assert_eq!(loaded_ws, ws);

        // Duplicate offsets deduplicate on load for both bookmark store and workspace
        let dup_bms = vec![
            super::Bookmark {
                offset: 8,
                length: 2,
                label: "First".to_owned(),
                color: crate::hex_grid::BookmarkColor::Amber,
            },
            super::Bookmark {
                offset: 8,
                length: 4,
                label: "Dup".to_owned(),
                color: crate::hex_grid::BookmarkColor::Green,
            },
        ];
        super::save_file_bookmarks(dir.path(), &sample_file, &dup_bms).unwrap();
        assert_eq!(
            super::load_file_bookmarks(dir.path(), &sample_file)
                .value
                .len(),
            1
        );

        // Legacy partial config.toml preserves safe defaults & new settings roundtrip cleanly
        std::fs::write(
            dir.path().join("config.toml"),
            "theme = \"light\"\nwatch_poll_ms = 999\n",
        )
        .unwrap();
        let legacy = super::AppConfig::load_from_dir(dir.path()).value;
        assert_eq!(legacy.theme, crate::theme::ThemeMode::Light);
        assert!(legacy.dim_null_bytes);
        assert!(legacy.pre_save_integrity_check);
        assert_eq!(legacy.watch_poll_ms, 600);
        assert_eq!(legacy.memory_profile, super::MemoryProfile::Balanced);

        let custom = super::AppConfig {
            lowercase_hex: true,
            dim_null_bytes: false,
            show_structure_tints: false,
            show_text_column: false,
            default_read_only: true,
            default_edit_mode: super::ConfigEditMode::Insert,
            pre_save_integrity_check: false,
            watch_poll_ms: 300,
            memory_profile: super::MemoryProfile::Low,
            ..super::AppConfig::default()
        };
        custom.save_to_dir(dir.path()).unwrap();
        let reloaded = super::AppConfig::load_from_dir(dir.path()).value;
        assert_eq!(reloaded, custom);
    }

    /// Copies kept next to `file` by `keep_invalid_copy`, sorted.
    fn kept_copies(file: &std::path::Path) -> Vec<std::path::PathBuf> {
        let prefix = format!("{}.invalid-", file.file_name().unwrap().to_string_lossy());
        let mut copies: Vec<_> = std::fs::read_dir(file.parent().unwrap())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
            .map(|e| e.path())
            .collect();
        copies.sort();
        copies
    }

    #[test]
    fn malformed_config_is_backed_up_and_defaults_load() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let broken = "theme = \"light\"\nbytes_per_row = \n";
        std::fs::write(&cfg_path, broken).unwrap();

        let loaded = AppConfig::load_from_dir(dir.path());
        assert_eq!(loaded.value, AppConfig::default());
        let warning = loaded.warning.expect("a malformed config must be reported");
        assert!(warning.contains("not valid TOML (line 2:"), "{warning}");
        let copies = kept_copies(&cfg_path);
        assert_eq!(copies.len(), 1);
        assert!(
            warning.contains(&copies[0].display().to_string()),
            "{warning}"
        );
        assert_eq!(std::fs::read_to_string(&copies[0]).unwrap(), broken);

        // Loading the same broken file again reuses the copy instead of piling up new ones.
        assert!(AppConfig::load_from_dir(dir.path()).warning.is_some());
        assert_eq!(kept_copies(&cfg_path), copies);

        // Saving replaces the broken file; the copy keeps the user's original text.
        let mut cfg = loaded.value;
        cfg.record_recent(&dir.path().join("opened.bin"));
        cfg.save_to_dir(dir.path()).unwrap();
        let reloaded = AppConfig::load_from_dir(dir.path());
        assert!(reloaded.warning.is_none());
        assert_eq!(reloaded.value, cfg);
        assert_eq!(kept_copies(&cfg_path), copies);
        assert_eq!(std::fs::read_to_string(&copies[0]).unwrap(), broken);

        // A file that is not UTF-8 is kept as well.
        std::fs::write(&cfg_path, [0xFF, 0xFE, b'x']).unwrap();
        let binary = AppConfig::load_from_dir(dir.path());
        assert_eq!(binary.value, AppConfig::default());
        assert!(binary.warning.unwrap().contains("not UTF-8"));
        assert_eq!(kept_copies(&cfg_path).len(), 2);
    }

    #[test]
    fn config_with_one_bad_field_keeps_its_other_fields() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        // `dim_null_bytes` has the wrong type (a hand-edit typo) and `memory_profile` holds a value
        // this version does not know (as a newer Nybble could write).
        let raw = "theme = \"light\"\nbytes_per_row = 32\nfont_size = \"large\"\n\
                   pre_save_integrity_check = false\ndefault_read_only = true\n\
                   recent_files = [\"/a/b.bin\", \"/c/d.bin\"]\ndim_null_bytes = 1\n\
                   memory_profile = \"huge\"\n";
        std::fs::write(&cfg_path, raw).unwrap();

        let loaded = AppConfig::load_from_dir(dir.path());
        let cfg = &loaded.value;
        assert_eq!(cfg.theme, ThemeMode::Light);
        assert_eq!(cfg.bytes_per_row, 32);
        assert_eq!(cfg.font_size, super::HexFontSize::Large);
        assert!(!cfg.pre_save_integrity_check);
        assert!(cfg.default_read_only);
        assert_eq!(
            cfg.recent_files,
            [
                std::path::PathBuf::from("/a/b.bin"),
                std::path::PathBuf::from("/c/d.bin")
            ]
        );
        assert!(cfg.dim_null_bytes, "the invalid setting takes its default");
        assert_eq!(cfg.memory_profile, super::MemoryProfile::Balanced);
        let warning = loaded.warning.expect("dropped settings must be reported");
        assert!(
            warning.contains("dim_null_bytes, memory_profile"),
            "{warning}"
        );
        assert!(warning.contains("expected a boolean"), "{warning}");
        let copies = kept_copies(&cfg_path);
        assert_eq!(copies.len(), 1);
        assert_eq!(std::fs::read_to_string(&copies[0]).unwrap(), raw);
    }

    #[test]
    fn settings_unknown_to_this_version_are_reported_and_kept() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        // As a newer Nybble could write it: a new setting and a new section next to known ones.
        let raw = "theme = \"light\"\nfuture_setting = 3\n\n[future_section]\nx = 1\n";
        std::fs::write(&cfg_path, raw).unwrap();

        let loaded = AppConfig::load_from_dir(dir.path());
        assert_eq!(loaded.value.theme, ThemeMode::Light);
        let warning = loaded
            .warning
            .expect("settings a save drops must be reported");
        assert!(
            warning.contains("not kept when saved: future_section, future_setting"),
            "{warning}"
        );
        let copies = kept_copies(&cfg_path);
        assert_eq!(copies.len(), 1);
        assert_eq!(std::fs::read_to_string(&copies[0]).unwrap(), raw);
        loaded.value.save_to_dir(dir.path()).unwrap();
        let reloaded = AppConfig::load_from_dir(dir.path());
        assert!(reloaded.warning.is_none());
        assert_eq!(reloaded.value.theme, ThemeMode::Light);
        assert_eq!(kept_copies(&cfg_path), copies);

        // Long lists are shortened for the status bar.
        let many: String = (1..=7).map(|i| format!("new_{i} = true\n")).collect();
        std::fs::write(&cfg_path, many).unwrap();
        let warning = AppConfig::load_from_dir(dir.path()).warning.unwrap();
        assert!(warning.contains("new_5, and 2 more"), "{warning}");

        // The same holds for bookmark fields.
        let file = dir.path().join("sample.bin");
        std::fs::write(&file, [0u8; 64]).unwrap();
        let store = super::bookmark_store_path(dir.path(), &file);
        std::fs::create_dir_all(store.parent().unwrap()).unwrap();
        let raw = "[[bookmarks]]\noffset = 8\nlabel = \"a\"\nnote = \"new\"\n\n\
                   [[bookmarks]]\noffset = 9\nlabel = \"b\"\n";
        std::fs::write(&store, raw).unwrap();
        let loaded = super::load_file_bookmarks(dir.path(), &file);
        assert_eq!(loaded.value.len(), 2);
        let warning = loaded
            .warning
            .expect("fields a save drops must be reported");
        assert!(
            warning.contains("not kept when saved: bookmarks[].note"),
            "{warning}"
        );
        assert_eq!(kept_copies(&store).len(), 1);
    }

    #[test]
    fn saving_over_a_file_broken_after_load_keeps_a_copy_first() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let cfg = AppConfig {
            theme: ThemeMode::HighContrast,
            ..AppConfig::default()
        };
        cfg.save_to_dir(dir.path()).unwrap();
        assert!(
            kept_copies(&cfg_path).is_empty(),
            "valid files are not copied"
        );

        // Hand-edited into an invalid state while Nybble was running.
        std::fs::write(&cfg_path, "theme = 7\n").unwrap();
        cfg.save_to_dir(dir.path()).unwrap();
        let copies = kept_copies(&cfg_path);
        assert_eq!(copies.len(), 1);
        assert_eq!(std::fs::read_to_string(&copies[0]).unwrap(), "theme = 7\n");
        assert_eq!(AppConfig::load_from_dir(dir.path()).value, cfg);

        // The same guard covers bookmark stores, including deleting the last bookmark.
        let file = dir.path().join("sample.bin");
        std::fs::write(&file, [0u8; 4]).unwrap();
        let store = super::bookmark_store_path(dir.path(), &file);
        std::fs::create_dir_all(store.parent().unwrap()).unwrap();
        std::fs::write(&store, "bookmarks = 3\n").unwrap();
        super::save_file_bookmarks(dir.path(), &file, &[]).unwrap();
        assert!(!store.exists());
        let store_copies = kept_copies(&store);
        assert_eq!(store_copies.len(), 1);
        assert_eq!(
            std::fs::read_to_string(&store_copies[0]).unwrap(),
            "bookmarks = 3\n"
        );
    }

    #[cfg(unix)]
    #[test]
    fn settings_files_that_cannot_be_copied_are_never_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let set_mode = |path: &std::path::Path, mode: u32| {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        std::fs::write(&cfg_path, "theme = \"light\"\n").unwrap();
        let file = dir.path().join("sample.bin");
        std::fs::write(&file, [0u8; 4]).unwrap();
        let store = super::bookmark_store_path(dir.path(), &file);
        std::fs::create_dir_all(store.parent().unwrap()).unwrap();
        std::fs::write(&store, "[[bookmarks]]\noffset = 1\nlabel = \"x\"\n").unwrap();

        // Unreadable files (mode 000 here, usually another owner in practice) can be neither
        // checked nor copied, although their writable directory would let a save replace them.
        set_mode(&cfg_path, 0o000);
        set_mode(&store, 0o000);
        // Privileged users (root in some CI containers) can still read them: nothing to test.
        if std::fs::read(&cfg_path).is_err() {
            let loaded = AppConfig::load_from_dir(dir.path());
            assert_eq!(loaded.value, AppConfig::default());
            let warning = loaded.warning.expect("an unreadable file must be reported");
            assert!(warning.contains("will not be overwritten"), "{warning}");
            assert!(loaded.value.save_to_dir(dir.path()).is_err());
            let bookmarks = super::load_file_bookmarks(dir.path(), &file);
            assert!(bookmarks.value.is_empty() && bookmarks.warning.is_some());
            assert!(super::save_file_bookmarks(dir.path(), &file, &[]).is_err());
        }
        set_mode(&cfg_path, 0o644);
        set_mode(&store, 0o644);
        assert_eq!(
            std::fs::read_to_string(&cfg_path).unwrap(),
            "theme = \"light\"\n"
        );
        assert!(store.exists());

        // An invalid file in a directory where no copy can be written is reported the same way.
        let ro_dir = dir.path().join("ro");
        std::fs::create_dir(&ro_dir).unwrap();
        let raw = "theme = \"light\"\ndim_null_bytes = 1\n";
        std::fs::write(ro_dir.join("config.toml"), raw).unwrap();
        set_mode(&ro_dir, 0o555);
        if std::fs::write(ro_dir.join("probe"), b"").is_err() {
            let loaded = AppConfig::load_from_dir(&ro_dir);
            assert_eq!(loaded.value.theme, ThemeMode::Light);
            let warning = loaded.warning.expect("dropped settings must be reported");
            assert!(warning.contains("No copy could be kept"), "{warning}");
            assert!(warning.contains("will not be overwritten"), "{warning}");
            assert!(loaded.value.save_to_dir(&ro_dir).is_err());
        }
        set_mode(&ro_dir, 0o755);
        assert_eq!(
            std::fs::read_to_string(ro_dir.join("config.toml")).unwrap(),
            raw
        );
    }

    #[test]
    fn bookmark_store_with_bad_entries_keeps_the_rest_and_is_backed_up() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("sample.bin");
        std::fs::write(&file, [0u8; 64]).unwrap();
        let store = super::bookmark_store_path(dir.path(), &file);
        std::fs::create_dir_all(store.parent().unwrap()).unwrap();
        // One color from a newer version, one entry without a label, one valid entry.
        let raw = "[[bookmarks]]\noffset = 16\nlength = 4\nlabel = \"keep me\"\ncolor = \"teal\"\n\n\
                   [[bookmarks]]\noffset = 24\n\n\
                   [[bookmarks]]\noffset = 8\nlabel = \"fine\"\ncolor = \"blue\"\n";
        std::fs::write(&store, raw).unwrap();

        let loaded = super::load_file_bookmarks(dir.path(), &file);
        assert_eq!(
            loaded.value,
            vec![
                super::Bookmark {
                    offset: 8,
                    length: 1,
                    label: "fine".to_owned(),
                    color: crate::hex_grid::BookmarkColor::Blue,
                },
                super::Bookmark {
                    offset: 16,
                    length: 4,
                    label: "keep me".to_owned(),
                    color: crate::hex_grid::BookmarkColor::default(),
                },
            ]
        );
        let warning = loaded.warning.expect("dropped data must be reported");
        assert!(warning.contains("2 of 3 bookmark(s)"), "{warning}");
        assert!(warning.contains("teal"), "{warning}");
        let copies = kept_copies(&store);
        assert_eq!(copies.len(), 1);
        assert_eq!(std::fs::read_to_string(&copies[0]).unwrap(), raw);

        // Saving rewrites the store cleanly and keeps the single copy.
        super::save_file_bookmarks(dir.path(), &file, &loaded.value).unwrap();
        let reloaded = super::load_file_bookmarks(dir.path(), &file);
        assert!(reloaded.warning.is_none());
        assert_eq!(reloaded.value, loaded.value);
        assert_eq!(kept_copies(&store), copies);
    }

    #[test]
    fn unknown_bookmark_fields_next_to_an_invalid_one_are_reported_too() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("sample.bin");
        std::fs::write(&file, [0u8; 64]).unwrap();
        let store = super::bookmark_store_path(dir.path(), &file);
        std::fs::create_dir_all(store.parent().unwrap()).unwrap();
        // As a newer Nybble could write it: a new color, and new fields on the store and on entries.
        let raw = "version = 2\n\n[[bookmarks]]\noffset = 1\nlabel = \"a\"\ncolor = \"teal\"\n\
                   note = \"newer\"\n\n[[bookmarks]]\noffset = 2\nlabel = \"b\"\n\
                   pinned = true\n";
        std::fs::write(&store, raw).unwrap();

        let loaded = super::load_file_bookmarks(dir.path(), &file);
        assert_eq!(loaded.value.len(), 2);
        let warning = loaded.warning.expect("dropped data must be reported");
        assert!(
            warning.contains("1 of 2 bookmark(s) had invalid data (color: unknown variant `teal`"),
            "{warning}"
        );
        assert!(
            warning.contains(
                "; kept 2; unknown to this version, not kept when saved: bookmarks[].note, \
                 bookmarks[].pinned, version. Original kept as "
            ),
            "{warning}"
        );
        assert_eq!(kept_copies(&store).len(), 1);
    }

    #[test]
    fn workspace_tab_without_read_only_flag_opens_read_only() {
        let dir = tempdir().unwrap();
        let ws_path = dir.path().join("hand.nybble-workspace.toml");
        std::fs::write(
            &ws_path,
            "[[tabs]]\npath = \"a.bin\"\n\n[[tabs]]\npath = \"b.bin\"\nread_only = false\n",
        )
        .unwrap();
        let ws = super::WorkspaceFile::load_from_path(&ws_path).unwrap();
        assert!(ws.tabs[0].read_only);
        assert!(!ws.tabs[1].read_only);
    }

    #[test]
    fn unknown_settings_next_to_an_invalid_one_are_reported_too() {
        let dir = tempdir().unwrap();
        let raw = "theme = \"light\"\ndim_null_bytes = 1\nfuture_key = 5\n";
        std::fs::write(dir.path().join("config.toml"), raw).unwrap();

        let loaded = AppConfig::load_from_dir(dir.path());
        assert_eq!(loaded.value.theme, ThemeMode::Light);
        let warning = loaded.warning.expect("dropped settings must be reported");
        assert!(
            warning.contains("invalid value reset to its default: dim_null_bytes ("),
            "{warning}"
        );
        assert!(
            warning.contains("; unknown to this version, not kept when saved: future_key."),
            "{warning}"
        );
    }

    #[test]
    fn at_most_five_copies_of_a_settings_file_are_kept_oldest_deleted_first() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        let copies_of = |dir: &std::path::Path| -> Vec<String> {
            let mut names: Vec<String> = std::fs::read_dir(dir)
                .unwrap()
                .flatten()
                .map(|e| e.file_name().to_string_lossy().into_owned())
                .filter(|n| super::invalid_copy_stamp("config.toml.invalid-", n).is_some())
                .collect();
            names.sort();
            names
        };
        // Copies from earlier launches, oldest first (numbers compare as numbers, not as text).
        let earlier = [
            "config.toml.invalid-9",
            "config.toml.invalid-10",
            "config.toml.invalid-10-2",
            "config.toml.invalid-10-10",
            "config.toml.invalid-11",
            "config.toml.invalid-12",
        ];
        // Names this feature never writes, and copies of other files: never deleted.
        let others = [
            "config.toml.invalid-",
            "config.toml.invalid-x",
            "config.toml.invalid-+5",
            "config.toml.invalid-007",
            "config.toml.invalid-5-",
            "config.toml.invalid-5-0",
            "config.toml.invalid-5-01",
            "config.toml.invalid-5-1-2",
            "config.toml.invalid-5.bak",
            "config.toml.invalid5",
            "xconfig.toml.invalid-1",
            "other.toml.invalid-1",
        ];
        for name in earlier.iter().chain(&others) {
            std::fs::write(dir.path().join(name), format!("copy {name}\n")).unwrap();
        }

        std::fs::write(&cfg_path, "theme = 0\n").unwrap();
        let warning = AppConfig::load_from_dir(dir.path()).warning.unwrap();
        let newest = dir.path().join(
            warning
                .rsplit_once("Original kept as ")
                .map(|(_, copy)| std::path::Path::new(copy).file_name().unwrap())
                .unwrap(),
        );
        assert_eq!(std::fs::read_to_string(&newest).unwrap(), "theme = 0\n");
        let newest_name = newest.file_name().unwrap().to_string_lossy().into_owned();
        let mut expected: Vec<String> = earlier[2..].iter().map(|n| n.to_string()).collect();
        expected.push(newest_name);
        expected.sort();
        assert_eq!(copies_of(dir.path()), expected);
        for name in others {
            assert!(dir.path().join(name).exists(), "{name} must be left alone");
        }

        // Two Nybble versions used in turn: each launch of this one sees new content to keep.
        let mut kept_in_turn = Vec::new();
        for turn in 1..=7 {
            let raw = format!("theme = {turn}\n");
            std::fs::write(&cfg_path, &raw).unwrap();
            let warning = AppConfig::load_from_dir(dir.path()).warning.unwrap();
            let copy = warning
                .rsplit_once("Original kept as ")
                .unwrap()
                .1
                .to_owned();
            assert_eq!(std::fs::read_to_string(&copy).unwrap(), raw);
            assert!(copies_of(dir.path()).len() <= 5);
            kept_in_turn.push(copy);
        }
        // The five newest remain, and content kept earlier is still reused.
        let mut newest_five: Vec<String> = kept_in_turn[2..]
            .iter()
            .map(|copy| {
                let name = std::path::Path::new(copy).file_name().unwrap();
                name.to_string_lossy().into_owned()
            })
            .collect();
        newest_five.sort();
        assert_eq!(copies_of(dir.path()), newest_five);
        std::fs::write(&cfg_path, "theme = 3\n").unwrap();
        let warning = AppConfig::load_from_dir(dir.path()).warning.unwrap();
        assert!(warning.ends_with(&kept_in_turn[2]), "{warning}");
        assert_eq!(copies_of(dir.path()), newest_five);

        // A copy just made is kept even when earlier copies claim to be newer (clock changes).
        let skewed = tempdir().unwrap();
        let future: Vec<String> = (0..5)
            .map(|n| match n {
                0 => "config.toml.invalid-99999999999".to_owned(),
                n => format!("config.toml.invalid-99999999999-{n}"),
            })
            .collect();
        for name in &future {
            std::fs::write(skewed.path().join(name), "old\n").unwrap();
        }
        std::fs::write(skewed.path().join("config.toml"), "theme = 0\n").unwrap();
        let warning = AppConfig::load_from_dir(skewed.path()).warning.unwrap();
        let copy = warning.rsplit_once("Original kept as ").unwrap().1;
        assert_eq!(std::fs::read_to_string(copy).unwrap(), "theme = 0\n");
        let left = copies_of(skewed.path());
        assert_eq!(left.len(), 5);
        assert!(!left.contains(&future[0]), "{left:?}");
    }

    #[test]
    fn files_moved_aside_keep_their_content_and_never_replace_a_copy() {
        let dir = tempdir().unwrap();
        let session = dir.path().join("last-session.nybble-workspace.toml");
        let mut moved = Vec::new();
        // In quick succession, so that some land in the same second and need a further name.
        for turn in 0..5 {
            std::fs::write(&session, format!("turn {turn}\n")).unwrap();
            moved.push(super::move_aside(&session).unwrap());
            assert!(!session.exists());
        }
        for (turn, copy) in moved.iter().enumerate() {
            assert_eq!(
                std::fs::read_to_string(copy).unwrap(),
                format!("turn {turn}\n")
            );
        }
        assert_eq!(kept_copies(&session), {
            let mut sorted = moved.clone();
            sorted.sort();
            sorted
        });
        // Nothing to move: the error is reported and no copy is pruned to make room.
        assert!(super::move_aside(&session).is_err());
        assert_eq!(kept_copies(&session).len(), 5);

        // A name taken since the copies were listed (by another launch) is skipped, not replaced.
        let prefix = "last-session.nybble-workspace.toml.invalid-";
        let taken = dir.path().join(format!("{prefix}7"));
        std::fs::write(&taken, "another launch\n").unwrap();
        std::fs::write(&session, "this launch\n").unwrap();
        let copy = super::rename_to_free_copy_name(&session, dir.path(), prefix, 7, 0).unwrap();
        assert_eq!(copy, dir.path().join(format!("{prefix}7-1")));
        assert_eq!(std::fs::read_to_string(&taken).unwrap(), "another launch\n");
        assert_eq!(std::fs::read_to_string(&copy).unwrap(), "this launch\n");
    }

    #[test]
    fn copies_stamped_in_the_future_are_deleted_before_real_ones() {
        let dir = tempdir().unwrap();
        let cfg_path = dir.path().join("config.toml");
        // Copies made while the clock was far ahead.
        let future: Vec<String> = (0..4)
            .map(|n| match n {
                0 => "config.toml.invalid-99999999999".to_owned(),
                n => format!("config.toml.invalid-99999999999-{n}"),
            })
            .collect();
        for name in &future {
            std::fs::write(dir.path().join(name), "old\n").unwrap();
        }

        // Later launches, with the clock right again, each keep a copy of new content.
        let mut made = Vec::new();
        for turn in 0..4 {
            std::fs::write(&cfg_path, format!("theme = {turn}\n")).unwrap();
            let warning = AppConfig::load_from_dir(dir.path()).warning.unwrap();
            let copy = warning.rsplit_once("Original kept as ").unwrap().1;
            made.push(copy.to_owned());
        }
        // The real history is kept; the future-stamped copies go first.
        for copy in &made {
            assert!(std::path::Path::new(copy).exists(), "{copy} was deleted");
        }
        let left: Vec<&String> = future
            .iter()
            .filter(|name| dir.path().join(name).exists())
            .collect();
        assert_eq!(left, [&future[3]]);
        assert_eq!(kept_copies(&cfg_path).len(), 5);
    }

    #[test]
    fn workspaces_too_large_to_be_read_back_are_not_written() {
        use super::{
            Bookmark, MAX_WORKSPACE_FILE_BYTES, WorkspaceFile, WorkspaceSaveError, WorkspaceTab,
        };
        let dir = tempdir().unwrap();
        let ws_path = dir.path().join("w.nybble-workspace.toml");
        let with_label = |label: String| WorkspaceFile {
            version: 1,
            active_tab: 0,
            tabs: vec![WorkspaceTab {
                path: dir.path().join("a.bin"),
                read_only: true,
                cursor: 0,
                top_row: 0,
                base_address: 0,
                format: None,
                schema_path: None,
                diff_path: None,
                bookmarks: vec![Bookmark {
                    offset: 0,
                    length: 1,
                    label,
                    color: crate::hex_grid::BookmarkColor::default(),
                }],
            }],
        };
        // A label of plain letters is written as is, so its length sets the file's size exactly.
        let base = toml::to_string_pretty(&with_label(String::new()))
            .unwrap()
            .len();
        let room = MAX_WORKSPACE_FILE_BYTES as usize - base;

        // At the limit: written, and read back.
        let at_limit = with_label("x".repeat(room));
        at_limit.save_to_path(&ws_path).unwrap();
        assert_eq!(
            std::fs::metadata(&ws_path).unwrap().len(),
            MAX_WORKSPACE_FILE_BYTES
        );
        assert!(at_limit.to_text().unwrap() == std::fs::read_to_string(&ws_path).unwrap());
        assert_eq!(WorkspaceFile::load_from_path(&ws_path).unwrap(), at_limit);

        // One byte more: refused, and the file already there is left as it was.
        let too_large = with_label("x".repeat(room + 1));
        let err = too_large.save_to_path(&ws_path).unwrap_err();
        assert_eq!(too_large.to_text().unwrap_err(), err);
        assert_eq!(
            err,
            WorkspaceSaveError::TooLarge {
                tabs: 1,
                bookmarks: 1
            }
        );
        assert_eq!(
            err.to_string(),
            "it would be larger than 2 MiB, the most a workspace file may have (1 tab(s), \
             1 bookmark(s))"
        );
        assert_eq!(WorkspaceFile::load_from_path(&ws_path).unwrap(), at_limit);
        // Nothing is created for a new path either.
        let fresh = dir.path().join("new").join("w.nybble-workspace.toml");
        assert!(too_large.save_to_path(&fresh).is_err());
        assert!(!fresh.parent().unwrap().exists());
    }

    #[test]
    fn workspace_files_are_size_checked_and_bookmarks_capped() {
        use super::{
            Bookmark, MAX_WORKSPACE_BOOKMARKS, MAX_WORKSPACE_FILE_BYTES, WorkspaceBookmarkBudget,
            WorkspaceFile,
        };
        assert_eq!(MAX_WORKSPACE_BOOKMARKS, 10_000);
        assert_eq!(MAX_WORKSPACE_FILE_BYTES, 2 * 1024 * 1024);
        let dir = tempdir().unwrap();

        // Read sorted by offset, one per offset, all of them.
        let ws_path = dir.path().join("marks.nybble-workspace.toml");
        let mut raw = String::from("[[tabs]]\npath = \"a.bin\"\n");
        for offset in (0..MAX_WORKSPACE_BOOKMARKS as u64 + 3).rev().chain([5]) {
            raw.push_str(&format!(
                "[[tabs.bookmarks]]\noffset = {offset}\nlabel = \"b\"\n"
            ));
        }
        std::fs::write(&ws_path, raw).unwrap();
        let loaded = WorkspaceFile::load_from_path(&ws_path).unwrap();
        let mut marks = loaded.tabs[0].bookmarks.clone();
        assert_eq!(marks.len(), MAX_WORKSPACE_BOOKMARKS + 3);
        assert!(
            marks
                .windows(2)
                .all(|pair| pair[0].offset + 1 == pair[1].offset)
        );

        // A budget keeps those with the lowest offsets.
        let mut budget = WorkspaceBookmarkBudget::default();
        assert_eq!(budget.note(), None);
        budget.take(&mut marks);
        assert_eq!(marks.len(), MAX_WORKSPACE_BOOKMARKS);
        assert_eq!(marks[0].offset, 0);
        assert_eq!(
            marks[MAX_WORKSPACE_BOOKMARKS - 1].offset,
            MAX_WORKSPACE_BOOKMARKS as u64 - 1
        );
        assert_eq!(
            budget.note().as_deref(),
            Some("3 bookmark(s) not loaded: a workspace keeps at most 10000")
        );

        // It holds over all the tabs it takes from: those taken first keep theirs.
        let marks = |count: u64| -> Vec<Bookmark> {
            (0..count)
                .map(|offset| Bookmark {
                    offset,
                    length: 1,
                    label: String::new(),
                    color: crate::hex_grid::BookmarkColor::default(),
                })
                .collect()
        };
        let mut budget = WorkspaceBookmarkBudget::default();
        let mut tabs = [marks(6_000), marks(6_000), marks(5)];
        for tab in &mut tabs {
            budget.take(tab);
        }
        assert_eq!(tabs.each_ref().map(Vec::len), [6_000, 4_000, 0]);
        assert_eq!(tabs[1][3_999].offset, 3_999);
        assert_eq!(
            budget.note().as_deref(),
            Some("2005 bookmark(s) not loaded: a workspace keeps at most 10000")
        );

        // Too large: refused from its size alone (a sparse file, so nothing is read).
        let big = dir.path().join("big.nybble-workspace.toml");
        let file = std::fs::File::create(&big).unwrap();
        file.set_len(MAX_WORKSPACE_FILE_BYTES + 1).unwrap();
        for err in [
            WorkspaceFile::load_from_path(&big).unwrap_err(),
            WorkspaceFile::check_size(&big).unwrap_err(),
        ] {
            assert!(
                err.starts_with("failed to read workspace")
                    && err.ends_with("larger than 2 MiB, the most a workspace file may have"),
                "{err}"
            );
        }
        // At the limit it is read.
        drop(file);
        let mut text = String::from("[[tabs]]\npath = \"a.bin\"\n#");
        text.push_str(&"x".repeat(MAX_WORKSPACE_FILE_BYTES as usize - text.len() - 1));
        text.push('\n');
        assert_eq!(text.len() as u64, MAX_WORKSPACE_FILE_BYTES);
        std::fs::write(&big, text).unwrap();
        assert!(WorkspaceFile::check_size(&big).is_ok());
        let loaded = WorkspaceFile::load_from_path(&big).unwrap();
        assert_eq!(loaded.tabs.len(), 1);

        // An error stays one short line for the status bar, however long the bad value is.
        let raw = format!(
            "[[tabs]]\npath = \"a.bin\"\n[[tabs.bookmarks]]\noffset = 1\nlabel = \"x\"\n\
             color = \"{}\"\n",
            "z".repeat(100_000)
        );
        std::fs::write(&ws_path, raw).unwrap();
        let err = WorkspaceFile::load_from_path(&ws_path).unwrap_err();
        assert!(
            err.starts_with("invalid workspace") && err.contains(": line 6: unknown variant `zzz"),
            "{err}"
        );
        assert!(
            err.ends_with("...") && err.len() < 500,
            "{} bytes",
            err.len()
        );
    }
}
