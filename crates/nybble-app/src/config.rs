use std::io::Write as _;
use std::path::{Path, PathBuf};

use nybble_core::{EditMode, Endianness, format_hex_lower, sha256_bytes};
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

/// Resource budget preset controlling per-tab page cache, undo depth, and auto-scan caps.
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
                "4 MiB page cache/tab, 100 undo steps/tab, 8 MiB auto-stats & watch-delta cap"
            }
            Self::Balanced => {
                "16 MiB page cache/tab, 1,000 undo steps/tab, 64 MiB auto-stats, 32 MiB watch-delta"
            }
            Self::High => {
                "64 MiB page cache/tab, unlimited undo, 128 MiB auto-stats, 64 MiB watch-delta"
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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    pub fn load_from_dir(dir: &Path) -> Self {
        let path = dir.join("config.toml");
        let Ok(raw) = std::fs::read_to_string(path) else {
            return Self::default();
        };
        let mut cfg: Self = toml::from_str(&raw).unwrap_or_default();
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
        cfg
    }

    pub fn save_to_dir(&self, dir: &Path) -> std::io::Result<()> {
        std::fs::create_dir_all(dir)?;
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

pub fn load_file_bookmarks(config_dir: &Path, file_path: &Path) -> Vec<Bookmark> {
    let path = bookmark_store_path(config_dir, file_path);
    let Ok(raw) = std::fs::read_to_string(path) else {
        return Vec::new();
    };
    let mut store: BookmarkStore = toml::from_str(&raw).unwrap_or_default();
    for bm in &mut store.bookmarks {
        bm.length = bm.length.max(1);
    }
    store.bookmarks.sort_by_key(|b| b.offset);
    store.bookmarks.dedup_by_key(|b| b.offset);
    store.bookmarks
}

pub fn save_file_bookmarks(
    config_dir: &Path,
    file_path: &Path,
    bookmarks: &[Bookmark],
) -> std::io::Result<()> {
    let dest = bookmark_store_path(config_dir, file_path);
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
    #[serde(default)]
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
    pub fn load_from_path(path: &Path) -> Result<Self, String> {
        let raw = std::fs::read_to_string(path)
            .map_err(|e| format!("failed to read workspace {}: {e}", path.display()))?;
        let mut ws: Self = toml::from_str(&raw)
            .map_err(|e| format!("invalid workspace {}: {e}", path.display()))?;
        for tab in &mut ws.tabs {
            for bm in &mut tab.bookmarks {
                bm.length = bm.length.max(1);
            }
            tab.bookmarks.sort_by_key(|b| b.offset);
            tab.bookmarks.dedup_by_key(|b| b.offset);
        }
        Ok(ws)
    }

    /// Saves the workspace to a file of the user's choosing; a new file gets the usual mode
    /// for new files (`0o666` limited by the umask on Unix).
    pub fn save_to_path(&self, path: &Path) -> Result<(), String> {
        self.write_to_path(path, nybble_core::document::NewFileMode::Shared)
    }

    /// Saves the workspace like [`WorkspaceFile::save_to_path`], except that a new file is
    /// readable by its owner only; for the session file kept in the configuration directory.
    pub fn save_private_to_path(&self, path: &Path) -> Result<(), String> {
        self.write_to_path(path, nybble_core::document::NewFileMode::Private)
    }

    fn write_to_path(
        &self,
        path: &Path,
        mode: nybble_core::document::NewFileMode,
    ) -> Result<(), String> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create workspace dir: {e}"))?;
        let content =
            toml::to_string_pretty(self).map_err(|e| format!("workspace serialize error: {e}"))?;
        let mut temp = nybble_core::document::AtomicFile::create(path, mode)
            .map_err(|e| format!("workspace temp file error: {e}"))?;
        temp.as_file_mut()
            .write_all(content.as_bytes())
            .map_err(|e| format!("workspace write error: {e}"))?;
        temp.commit()
            .map_err(|e| format!("failed to persist workspace {}: {e}", path.display()))?;
        Ok(())
    }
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
        let loaded = AppConfig::load_from_dir(dir.path());
        assert_eq!(loaded, cfg);

        // Invalid bytes_per_row and byte_group get sanitized cleanly
        std::fs::write(
            dir.path().join("config.toml"),
            "bytes_per_row = 999\nbyte_group = 3\n",
        )
        .unwrap();
        let sanitized = AppConfig::load_from_dir(dir.path());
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
        assert_eq!(super::load_file_bookmarks(dir.path(), &sample_file), bms);
        super::save_file_bookmarks(dir.path(), &sample_file, &[]).unwrap();
        assert!(super::load_file_bookmarks(dir.path(), &sample_file).is_empty());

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
        assert_eq!(super::WorkspaceFile::load_from_path(&ws_path).unwrap(), ws);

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
            super::load_file_bookmarks(dir.path(), &sample_file).len(),
            1
        );

        // Legacy partial config.toml preserves safe defaults & new settings roundtrip cleanly
        std::fs::write(
            dir.path().join("config.toml"),
            "theme = \"light\"\nwatch_poll_ms = 999\n",
        )
        .unwrap();
        let legacy = super::AppConfig::load_from_dir(dir.path());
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
        let reloaded = super::AppConfig::load_from_dir(dir.path());
        assert_eq!(reloaded, custom);
    }
}
