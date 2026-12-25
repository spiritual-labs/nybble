use std::collections::{HashMap, HashSet};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use iced::futures::SinkExt;
use iced::futures::channel::oneshot;
use iced::keyboard::{self, Key, key::Named};
use iced::widget::operation::focus;
use iced::widget::{
    Id, Space, button, canvas, column, container, mouse_area, opaque, pick_list, row, rule,
    scrollable, stack, text, text_input, tooltip,
};
use iced::{
    Alignment, Background, Border, Color, Element, Length, Padding, Point, Size, Subscription,
    Task, Theme, clipboard, stream, window,
};
use nybble_core::document::ExternalChange;
use nybble_core::{
    ByteSource, ByteStats, ByteTransform, CompiledRegex, CopyFormat, CrcParams, DataInspector,
    DiffMode, DiffOptions, DiffResult, Document, DocumentSnapshot, EditMode, Endianness,
    ExtractedString, FillPattern, HexDumpOptions, InspectorField, MAX_PATCH_OUTPUT_BYTES,
    MaskedByte, MatchRuns, MinimapBucket, PatchFormat, SaveStrategy, SearchMatch, SearchProgress,
    SearchQuery, SliceSource, StringEncoding, StringExtractOptions, TypedSearchKind, apply_patch,
    compute_custom_crc, compute_minimap_profile, compute_selection_stats, concatenate_files,
    diff_sources, export_patch, export_patch_from_diff, extract_strings, for_each_match,
    format_bytes, format_bytes_at, format_hex_dump, inspector::format_display_char,
    parse_hex_pattern, parse_hex_wildcard_pattern, parse_smart_paste, parse_typed_search_bytes,
    search_all_matches, search_next_match, search_prev_match, split_file_chunks,
    write_hex_dump_cancellable,
};
use nybble_formats::{
    FormatKind, IntegrityIssue, IntegrityReport, LayoutExportFormat, NodeEditHint, ParseLimits,
    ParsedDocument, RegionSpan, SchemaEndian, SchemaRegistry, SchemaSpec, StructureNode,
    export_layout, generate_starter_schema_toml, import_ksy_file, scan_integrity,
};

use crate::builtin_schemas::{append_builtin_schemas, is_builtin};
use crate::cli::{parse_offset, parse_u64_arg};
use crate::config::{
    AppConfig, Bookmark, MemoryProfile, WorkspaceBookmarkBudget, WorkspaceFile, WorkspaceSaveError,
    WorkspaceTab, last_session_path, load_file_bookmarks, move_aside, save_file_bookmarks,
    user_schemas_dir,
};
use crate::hex_grid::{
    ActivePane, BookmarkColor, BookmarkOverlay, DiffSpan, GridOverlays, HexFontSize, HexGridCanvas,
    HexGridConfig, HexGridRenderer, HexGridState, RenderedGrid, TextEncoding,
};
use crate::histogram::{ByteHistogramCanvas, format_bin_summary, peak_byte};
use crate::palette::{PaletteCategory, PaletteItem, filter_and_rank};
use crate::scrollbar::{MinimapOverlay, VirtualScrollMath, VirtualScrollbar};
use crate::theme::{self, GridPalette, ThemeMode};

const GOTO_INPUT_ID: &str = "goto-input";
const SEARCH_INPUT_ID: &str = "search-input";
const INSPECTOR_INPUT_ID: &str = "inspector-input";
const BOOKMARK_INPUT_ID: &str = "bookmark-input";
const TRANSFORM_INPUT_ID: &str = "transform-input";
const STRINGS_FILTER_ID: &str = "strings-filter-input";
const BASE_ADDR_INPUT_ID: &str = "base-address-input";
const NODE_EDIT_INPUT_ID: &str = "node-edit-input";
const PALETTE_INPUT_ID: &str = "command-palette-input";
const SELECT_LEN_INPUT_ID: &str = "select-range-len-input";
const MAX_JUMP_HISTORY: usize = 64;
/// Replace All changes nothing if it would have to change more places than this. Adjacent
/// matches are one place. Each place takes up to 48 bytes of memory, or more if it inserts over
/// 64 KiB, which the undo history keeps until the document is saved.
const MAX_REPLACE_ALL_PLACES: usize = 5_000_000;
const MAX_FIND_ALL_RESULTS: usize = 20_000;
const SYNC_WATCH_DELTA_BYTES: u64 = 4 * 1024 * 1024;
const MAX_RESULTS_RENDERED: usize = 500;
const SYNC_STATS_THRESHOLD_BYTES: u64 = 256 * 1024;
/// Most tabs a workspace file may open (the last-session file is exempt): each tab keeps its file
/// open, two with a diff, and 64 such tabs stay within macOS's default limit of 256 open files.
const MAX_WORKSPACE_TABS: usize = 64;
/// Most of the tabs a workspace file lists beyond [`MAX_WORKSPACE_TABS`] that are kept, unopened,
/// for a save over that same file (see [`UnopenedWorkspaceTabs`]); such a save drops the others.
/// With [`MAX_WORKSPACE_TABS`] and [`crate::config::MAX_WORKSPACE_BOOKMARKS`] it bounds what saving
/// a workspace again writes (see [`crate::config::MAX_WORKSPACE_FILE_BYTES`]).
const MAX_UNOPENED_WORKSPACE_TABS: usize = 1_000;

#[derive(Debug, Clone, PartialEq, Eq)]
struct ActiveNodeEdit {
    node_id: u64,
    offset: u64,
    len: u64,
    hint: NodeEditHint,
    input: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ActiveBar {
    #[default]
    None,
    GoTo,
    Search,
    Patch,
    Bookmarks,
    Transform,
    Strings,
    CustomCrc,
    BaseAddress,
    SelectRange,
    FileTools,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct JumpEntry {
    cursor: u64,
    selection: Option<(u64, u64)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PointerWidth {
    U32,
    U64,
}

impl PointerWidth {
    fn byte_len(self) -> usize {
        match self {
            Self::U32 => 4,
            Self::U64 => 8,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::U32 => "u32",
            Self::U64 => "u64",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GoToTarget {
    Offset(u64),
    Range { start: u64, end_inclusive: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SearchMode {
    #[default]
    Hex,
    Utf8,
    Utf16,
    Number(TypedSearchKind),
    Regex,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DigestKind {
    Crc32,
    Crc32c,
    Crc16,
    Crc64,
    Adler32,
    Md5,
    Sha1,
    Sha256,
    Sha512,
    Blake3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FillModeChoice {
    #[default]
    FillSelection,
    InsertBlock,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FillPatternKind {
    #[default]
    Hex,
    Incrementing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TransformChoice {
    #[default]
    Xor,
    Not,
    And,
    Or,
    Add,
    Sub,
    ShiftLeft,
    ShiftRight,
    RotateLeft,
    RotateRight,
    Swap16,
    Swap32,
    Swap64,
}

impl TransformChoice {
    const ALL: &'static [Self] = &[
        Self::Xor,
        Self::Not,
        Self::And,
        Self::Or,
        Self::Add,
        Self::Sub,
        Self::ShiftLeft,
        Self::ShiftRight,
        Self::RotateLeft,
        Self::RotateRight,
        Self::Swap16,
        Self::Swap32,
        Self::Swap64,
    ];

    fn needs_param(self) -> bool {
        !matches!(self, Self::Not | Self::Swap16 | Self::Swap32 | Self::Swap64)
    }
}

impl std::fmt::Display for TransformChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Xor => "XOR (key)",
            Self::Not => "NOT",
            Self::And => "AND (byte)",
            Self::Or => "OR (byte)",
            Self::Add => "ADD (byte)",
            Self::Sub => "SUB (byte)",
            Self::ShiftLeft => "SHL (0..7)",
            Self::ShiftRight => "SHR (0..7)",
            Self::RotateLeft => "ROL (0..7)",
            Self::RotateRight => "ROR (0..7)",
            Self::Swap16 => "Swap 16-bit",
            Self::Swap32 => "Swap 32-bit",
            Self::Swap64 => "Swap 64-bit",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CrcPresetChoice {
    Crc16Ccitt,
    Crc16Ibm,
    #[default]
    Crc32Ieee,
    Crc32C,
    Crc64Ecma,
    Crc64Xz,
}

impl CrcPresetChoice {
    const ALL: &'static [Self] = &[
        Self::Crc16Ccitt,
        Self::Crc16Ibm,
        Self::Crc32Ieee,
        Self::Crc32C,
        Self::Crc64Ecma,
        Self::Crc64Xz,
    ];

    fn params(self) -> CrcParams {
        match self {
            Self::Crc16Ccitt => CrcParams::CRC16_CCITT_FALSE,
            Self::Crc16Ibm => CrcParams::CRC16_IBM,
            Self::Crc32Ieee => CrcParams::CRC32_IEEE,
            Self::Crc32C => CrcParams::CRC32C,
            Self::Crc64Ecma => CrcParams::CRC64_ECMA,
            Self::Crc64Xz => CrcParams::CRC64_XZ,
        }
    }
}

impl std::fmt::Display for CrcPresetChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Crc16Ccitt => "CRC-16/CCITT",
            Self::Crc16Ibm => "CRC-16/IBM",
            Self::Crc32Ieee => "CRC-32/IEEE",
            Self::Crc32C => "CRC-32C",
            Self::Crc64Ecma => "CRC-64/ECMA",
            Self::Crc64Xz => "CRC-64/XZ",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ResultsTab {
    #[default]
    Matches,
    Strings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SearchDirection {
    Forward,
    Backward,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopMenu {
    File,
    Edit,
    View,
    Tools,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ContextMenuTarget {
    Primary { offset: u64, pane: ActivePane },
    DiffRight { offset: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq)]
struct ContextMenuState {
    position: Point,
    target: ContextMenuTarget,
}

impl TopMenu {
    fn anchor_left(self) -> f32 {
        match self {
            Self::File => 6.0,
            Self::Edit => 60.0,
            Self::View => 114.0,
            Self::Tools => 172.0,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RowWidthChoice {
    B8,
    B16,
    B32,
}

impl RowWidthChoice {
    const ALL: [Self; 3] = [Self::B8, Self::B16, Self::B32];

    fn from_bytes_per_row(bpr: usize) -> Self {
        match bpr {
            8 => Self::B8,
            32 => Self::B32,
            _ => Self::B16,
        }
    }

    fn as_usize(self) -> usize {
        match self {
            Self::B8 => 8,
            Self::B16 => 16,
            Self::B32 => 32,
        }
    }
}

impl std::fmt::Display for RowWidthChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::B8 => "8 B",
            Self::B16 => "16 B",
            Self::B32 => "32 B",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OffsetBaseChoice {
    Hex,
    Dec,
}

impl OffsetBaseChoice {
    const ALL: [Self; 2] = [Self::Hex, Self::Dec];
}

impl std::fmt::Display for OffsetBaseChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Hex => "Hex",
            Self::Dec => "Dec",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditModeChoice {
    Overwrite,
    Insert,
}

impl EditModeChoice {
    const ALL: [Self; 2] = [Self::Overwrite, Self::Insert];

    fn from_edit_mode(mode: EditMode) -> Self {
        match mode {
            EditMode::Overwrite => Self::Overwrite,
            EditMode::Insert => Self::Insert,
        }
    }

    fn as_edit_mode(self) -> EditMode {
        match self {
            Self::Overwrite => EditMode::Overwrite,
            Self::Insert => EditMode::Insert,
        }
    }
}

impl std::fmt::Display for EditModeChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Overwrite => "OVR",
            Self::Insert => "INS",
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParserChoice {
    Auto,
    Builtin(FormatKind),
    /// A loaded `.toml` schema; `builtin` marks one compiled into the binary.
    Schema {
        id: String,
        name: String,
        builtin: bool,
    },
}

impl ParserChoice {
    const BUILTINS: [Self; 20] = [
        Self::Auto,
        Self::Builtin(FormatKind::Png),
        Self::Builtin(FormatKind::Jpeg),
        Self::Builtin(FormatKind::Webp),
        Self::Builtin(FormatKind::Gif),
        Self::Builtin(FormatKind::Zip),
        Self::Builtin(FormatKind::Tar),
        Self::Builtin(FormatKind::Gzip),
        Self::Builtin(FormatKind::Zstd),
        Self::Builtin(FormatKind::Pe),
        Self::Builtin(FormatKind::Elf),
        Self::Builtin(FormatKind::MachO),
        Self::Builtin(FormatKind::Wasm),
        Self::Builtin(FormatKind::Sqlite),
        Self::Builtin(FormatKind::Mp4),
        Self::Builtin(FormatKind::Pdf),
        Self::Builtin(FormatKind::Wav),
        Self::Builtin(FormatKind::Pcap),
        Self::Builtin(FormatKind::PcapNg),
        Self::Builtin(FormatKind::Protobuf),
    ];

    fn choices_with_schemas(registry: &SchemaRegistry, builtins: &[Arc<SchemaSpec>]) -> Vec<Self> {
        let mut choices = Self::BUILTINS.to_vec();
        for spec in registry.schemas() {
            choices.push(Self::Schema {
                id: spec.id.clone(),
                name: spec.name.clone(),
                builtin: is_builtin(builtins, spec),
            });
        }
        choices
    }
}

impl std::fmt::Display for ParserChoice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Auto => f.write_str("Auto (Detect / Schema)"),
            Self::Builtin(fmt) => f.write_str(fmt.display_name()),
            Self::Schema {
                name,
                builtin: true,
                ..
            } => write!(f, "Built-in schema: {name}"),
            Self::Schema { name, .. } => write!(f, "Schema: {name}"),
        }
    }
}

const THEME_MODES: [ThemeMode; 3] = [ThemeMode::Dark, ThemeMode::Light, ThemeMode::HighContrast];

#[derive(Debug, Clone)]
pub enum PendingAction {
    CloseWindow(window::Id),
    CloseTab(usize),
    OpenPath(PathBuf),
    OpenDialog,
    OpenWorkspaceDialog,
    OpenWorkspacePath(PathBuf),
    RevertToSaved,
}

#[derive(Debug, Clone)]
pub struct OpProgress {
    pub label: String,
    pub current: u64,
    pub total: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct WatchDeltaSummary {
    reload_seq: usize,
    old_len: u64,
    new_len: u64,
    max_delta_bytes: u64,
    changed_bytes: Option<u64>,
    hunk_count: usize,
    first_change_offset: Option<u64>,
    first_change_len: u64,
    top_regions: Vec<(String, u64)>,
    computing: bool,
}

#[derive(Debug, Clone)]
enum IntegrityChecklistTarget {
    SaveExisting,
    SaveAs(PathBuf),
    ManualOnly,
}

#[derive(Debug, Clone)]
struct IntegrityChecklistState {
    issues: Vec<IntegrityIssue>,
    selected: Vec<bool>,
    target: IntegrityChecklistTarget,
}

#[derive(Debug, Clone)]
struct InstalledSchemaEntry {
    id: String,
    name: String,
    path: PathBuf,
    detect_summary: String,
}

impl InstalledSchemaEntry {
    /// The schema manager's list of user schemas, built from what the registry loaded from the
    /// user schema folder, so it lists exactly the schemas that can be applied.
    fn catalog(loaded: Vec<(PathBuf, Arc<SchemaSpec>)>) -> Vec<Self> {
        loaded
            .into_iter()
            .map(|(path, spec)| Self {
                id: spec.id.clone(),
                name: spec.name.clone(),
                path,
                detect_summary: spec.auto_detect_summary(),
            })
            .collect()
    }
}

#[derive(Debug, Clone)]
pub enum Message {
    GridPressed(Point),
    GridRightPressed {
        local: Point,
        window: Point,
    },
    GridDragged(Point),
    GridScrolled(f32),
    GridHovered(Option<Point>),
    ScrollbarMoved(u64),
    KeyboardEvent(keyboard::Event),
    WindowEvent(window::Id, window::Event),
    ScaleFactorChanged(f32),
    ToggleEditMode,
    ToggleEndianness,
    SetBytesPerRow(usize),
    ToggleBar(ActiveBar),
    GoToInputChanged(String),
    SubmitGoTo,
    SelectStartInputChanged(String),
    SelectLenInputChanged(String),
    ToggleSelectByEnd,
    SubmitSelectRange,
    NavigateBack,
    NavigateForward,
    FollowPointer {
        offset: u64,
        width: PointerWidth,
    },
    SearchInputChanged(String),
    ToggleSearchMode,
    ToggleCaseSensitive,
    StartSearch(SearchDirection),
    CancelActiveOp,
    SearchProgress(u64, u64, u64),
    SearchCompleted {
        generation: u64,
        match_len: usize,
        wrapped: bool,
        result: Result<Option<u64>, String>,
    },
    ParsedCompleted(u64, ParsedDocument),
    TreeToggleExpand(u64),
    TreeSelectNode {
        offset: u64,
        length: u64,
    },
    RequestOpenDialog,
    OpenDialogPicked(Option<PathBuf>),
    RequestSchemaDialog,
    SchemaDialogPicked(Option<PathBuf>),
    ClearExplicitSchema,
    SetFormatOverride(Option<FormatKind>),
    RequestNewTabDialog,
    NewTabDialogPicked(Option<PathBuf>),
    SwitchTab(usize),
    NextTab,
    PrevTab,
    RequestCloseTab(usize),
    RequestSaveAs,
    SaveAsDialogPicked(Option<PathBuf>),
    ConfirmSaveAndContinue,
    ConfirmDiscardAndContinue,
    ConfirmCancel,
    SaveProgress {
        generation: u64,
        written: u64,
        total: u64,
    },
    SaveCompleted {
        generation: u64,
        path: PathBuf,
        saved_epoch: u64,
        result: Result<(), String>,
    },
    Undo,
    Redo,
    Save,
    CopyAs(CopyFormat),
    RequestPaste,
    ClipboardPaste(Option<String>),
    RequestDiffDialog,
    DiffFilePicked(Option<PathBuf>),
    OpenUnsavedDiff,
    CloseDiff,
    CycleDiffMode,
    ToggleDiffSyncScroll,
    DiffNextHunk,
    DiffPrevHunk,
    DiffProgressUpdate {
        generation: u64,
        scanned: u64,
        total: u64,
        hunks: usize,
    },
    DiffCompleted {
        generation: u64,
        result: Result<DiffResult, String>,
    },
    DiffRightPressed(Point),
    DiffRightRightPressed {
        local: Point,
        window: Point,
    },
    DiffRightDragged(Point),
    DiffRightScrolled(f32),
    DiffRightHovered(Option<Point>),
    RequestExportPatch(PatchFormat),
    ExportPatchPicked(PatchFormat, Option<PathBuf>),
    PatchExportCompleted {
        generation: u64,
        path: PathBuf,
        format: PatchFormat,
        bytes_len: usize,
        result: Result<(), String>,
    },
    RequestImportPatch,
    ImportPatchPicked(Option<PathBuf>),
    OpenRecentFile(PathBuf),
    ReloadSchemas,
    ReplaceInputChanged(String),
    ReplaceCurrent,
    StartReplaceAll,
    ReplaceAllMatchesFound {
        generation: u64,
        revision: u64,
        replacement: Vec<u8>,
        matches: Result<MatchRuns, String>,
    },
    BeginInspectorEdit(InspectorField, String),
    InspectorInputChanged(String),
    CommitInspectorEdit,
    CancelInspectorEdit,
    ToggleInspectorBit(u8),
    SelectionStatsComputed {
        generation: u64,
        revision: u64,
        start: u64,
        len: u64,
        stats: Result<Box<ByteStats>, String>,
    },
    CopyDigest(DigestKind),
    SetTypedSearchKind(TypedSearchKind),
    StartFindAll,
    FindAllCompleted {
        generation: u64,
        revision: u64,
        results: Result<Vec<SearchMatch>, String>,
    },
    StringsMinLenChanged(String),
    ToggleStringsEncoding(StringEncoding),
    StartExtractStrings,
    StringsExtracted {
        generation: u64,
        revision: u64,
        result: Result<(Vec<ExtractedString>, bool), String>,
    },
    SetResultsTab(ResultsTab),
    ResultsFilterChanged(String),
    CloseResultsDrawer,
    JumpResult {
        offset: u64,
        len: usize,
    },
    SetFillMode(FillModeChoice),
    ToggleFillPatternKind,
    FillPatternInputChanged(String),
    FillCountInputChanged(String),
    ApplyFillOrInsert,
    SetTransformChoice(TransformChoice),
    TransformParamChanged(String),
    ApplyTransform,
    SelectCrcPreset(CrcPresetChoice),
    CrcWidthChanged(String),
    CrcPolyChanged(String),
    CrcInitChanged(String),
    CrcXorOutChanged(String),
    ToggleCrcRefIn,
    ToggleCrcRefOut,
    ComputeCustomCrc,
    CustomCrcComputed {
        generation: u64,
        revision: u64,
        width: u8,
        result: Result<u64, String>,
    },
    ReloadExternalFile,
    KeepExternalFile,
    BookmarkInputChanged(String),
    AddBookmark,
    JumpBookmark(u64),
    RemoveBookmark(u64),
    ToggleMenu(TopMenu),
    CloseMenu,
    MenuInvoke(Box<Message>),
    SetTheme(ThemeMode),
    SetOffsetBase(bool),
    SetEditMode(EditMode),
    SelectParser(ParserChoice),
    SetByteGroup(usize),
    BaseAddressInputChanged(String),
    ApplyBaseAddress,
    ResetBaseAddress,
    MinimapComputed {
        generation: u64,
        revision: u64,
        buckets: Result<Vec<MinimapBucket>, String>,
    },
    RequestSaveSelection,
    SaveSelectionPicked(Option<PathBuf>),
    SaveSelectionCompleted {
        generation: u64,
        path: PathBuf,
        result: Result<u64, String>,
    },
    RequestInsertFile,
    InsertFilePicked(Option<PathBuf>),
    SplitChunkSizeChanged(String),
    RequestSplitFile,
    SplitOutDirPicked(Option<PathBuf>),
    SplitCompleted {
        generation: u64,
        result: Result<Vec<PathBuf>, String>,
    },
    RequestConcatFiles,
    ConcatInputsPicked(Option<Vec<PathBuf>>),
    ConcatDestPicked(Vec<PathBuf>, Option<PathBuf>),
    ConcatCompleted {
        generation: u64,
        path: PathBuf,
        result: Result<u64, String>,
    },
    BeginNodeEdit {
        node_id: u64,
        offset: u64,
        len: u64,
        hint: NodeEditHint,
    },
    NodeEditInputChanged(String),
    CommitNodeEdit,
    CancelNodeEdit,
    ApplyNodeRepair {
        offset: u64,
        bytes: Vec<u8>,
        label: String,
    },
    SetTextEncoding(TextEncoding),
    SetBookmarkColor(BookmarkColor),
    ToggleDiffHunksDrawer,
    DiffJumpHunk(usize),
    DiffMergeHunkToLeft(usize),
    ToggleSplitView,
    SplitPressed(Point),
    SplitDragged(Point),
    SplitScrolled(f32),
    SplitHovered(Option<Point>),
    SplitScrollbarMoved(u64),
    RequestSaveWorkspace,
    SaveWorkspacePicked(Option<PathBuf>),
    RequestOpenWorkspace,
    OpenWorkspacePicked(Option<PathBuf>),
    ToggleHistogramScale,
    HistogramHovered(Option<u8>),
    ComputeFileStats,
    ClearFileStats,
    DiffWithTab(usize),
    OpenBar(ActiveBar),
    CopyOffset(u64),
    CopyDiffRight(CopyFormat),
    ZeroSelectionOrCursor,
    DeleteSelection,
    SearchSelectedBytes,
    SelectAll,
    NewFile,
    OpenSelectionInTab,
    OpenSliceInTab {
        offset: u64,
        length: u64,
        label: Option<String>,
    },
    ToggleCommandPalette,
    CloseCommandPalette,
    CommandPaletteQueryChanged(String),
    CommandPaletteMoveSelection(i32),
    CommandPaletteExecuteSelected,
    CommandPaletteInvoke(Box<Message>),
    RunIntegrityCheck,
    IntegrityToggleItem(usize),
    IntegritySelectAll(bool),
    IntegrityJumpToIssue(usize),
    IntegrityRepairAndContinue,
    IntegritySaveAnyway,
    IntegrityDismiss,
    ToggleWatchMode,
    WatchTick,
    WatchDeltaCompleted {
        generation: u64,
        summary: WatchDeltaSummary,
    },
    WatchJumpFirstChange,
    WatchDiffPrevious,
    DismissWatchDelta,
    CopyLayoutExport(LayoutExportFormat),
    RequestExportLayout(LayoutExportFormat),
    ExportLayoutPicked(LayoutExportFormat, Option<PathBuf>),
    RequestExportHexDump,
    ExportHexDumpPicked(Option<PathBuf>),
    HexDumpExportCompleted {
        generation: u64,
        path: PathBuf,
        bytes_len: u64,
        markdown: bool,
        result: Result<(), String>,
    },
    OpenSchemaManager,
    CloseSchemaManager,
    RequestInstallSchema,
    InstallSchemaPicked(Option<PathBuf>),
    RequestImportKsy,
    ImportKsyPicked(Option<PathBuf>),
    RemoveInstalledSchema(PathBuf),
    ApplyInstalledSchema(String),
    SchemaCreateNameChanged(String),
    CreateStarterSchemaFromFile,
    CopySchemasDirPath,
    OpenSchemasFolder,
    ToggleSettings,
    CloseSettings,
    SetLowercaseHex(bool),
    SetDimNullBytes(bool),
    SetShowStructureTints(bool),
    SetShowTextColumn(bool),
    SetDefaultReadOnly(bool),
    SetDefaultEditMode(EditMode),
    SetPreSaveIntegrityCheck(bool),
    SetWatchPollMs(u64),
    SetMemoryProfile(MemoryProfile),
    SetFontSize(HexFontSize),
    ZoomIn,
    ZoomOut,
    ZoomReset,
    SetRestoreLastSession(bool),
    RequestRevertToSaved,
    ClearPageCaches,
    ClearRecentFiles,
    ResetSettingsToDefaults,
    OpenConfigFolder,
    CopyConfigDirPath,
}

#[derive(Debug, Clone, Default)]
pub struct LaunchConfig {
    pub files: Vec<PathBuf>,
    pub offset: Option<String>,
    pub read_only: bool,
    pub watch: bool,
    pub bytes_per_row: Option<usize>,
    pub byte_group: Option<usize>,
    pub base_address: u64,
    pub schema: Option<PathBuf>,
    pub format: Option<FormatKind>,
    pub diff: Option<PathBuf>,
    pub workspace: Option<PathBuf>,
    pub config_dir: Option<PathBuf>,
}

/// How the entries of a workspace file are opened (see [`NybbleApp::workspace_entries`]).
struct WorkspaceEntries<'a> {
    /// Nybble's own last-session file.
    is_session_file: bool,
    /// Most tabs opened; the others are kept for a save over the same file.
    tab_limit: usize,
    /// What relative entries are relative to: the workspace file's folder, or the cwd for `None`.
    base_dir: Option<&'a Path>,
}

impl WorkspaceEntries<'_> {
    fn resolve(&self, entry: &Path) -> PathBuf {
        match self.base_dir {
            Some(dir) if entry.is_relative() => dir.join(entry),
            _ => entry.to_path_buf(),
        }
    }
}

/// A workspace file as [`NybbleApp::read_workspace`] reads it, for
/// [`NybbleApp::load_workspace_now`] to load.
struct WorkspaceRead {
    /// The tabs it opens, in the order it lists them.
    tabs: Vec<WorkspaceReadTab>,
    /// Which of `tabs` is made active.
    active: usize,
    /// The entries it lists beyond the tabs it may open, kept with absolute paths (see
    /// [`UnopenedWorkspaceTabs`]), and how many it lists in all.
    unopened: Vec<WorkspaceTab>,
    unopened_count: usize,
    /// Nybble's own last-session file.
    is_session_file: bool,
    /// For the status bar: the tabs skipped, those not opened, the bookmarks not loaded.
    notes: Vec<String>,
    /// How many of `tabs` are writable, and the one to name in the status bar with whether it
    /// lies outside the workspace file's folder (such a tab is named first).
    writable: usize,
    first_writable: Option<(String, bool)>,
    /// What was wrong with a bookmark store read for `tabs`, if anything.
    bookmark_warning: Option<String>,
}

/// A tab [`NybbleApp::read_workspace`] opens.
struct WorkspaceReadTab {
    /// As listed, but with its paths resolved (see [`WorkspaceEntries::resolve`]), its cursor
    /// within its file, and only the bookmarks it takes from the workspace (see
    /// [`WorkspaceBookmarkBudget`]): none when `stored` has any.
    entry: WorkspaceTab,
    doc: Document,
    /// The bookmarks stored for its file, which it shows instead of the workspace's when there are
    /// any.
    stored: Vec<Bookmark>,
}

impl WorkspaceReadTab {
    /// What [`NybbleApp::build_workspace_file`] writes for this tab once it is loaded, but for the
    /// bookmarks stored for its file, which are the user's own; or a little more: the tab may show
    /// a lower `top_row`, and its schema and diff file are written only if they can be read.
    fn as_saved(&self) -> WorkspaceTab {
        WorkspaceTab {
            path: absolute_path(&self.entry.path),
            read_only: self.doc.read_only(),
            format: self
                .entry
                .format
                .as_deref()
                .and_then(FormatKind::from_cli_name)
                .map(|format| format.cli_name().to_owned()),
            schema_path: self.entry.schema_path.as_deref().map(absolute_path),
            diff_path: self.entry.diff_path.as_deref().map(absolute_path),
            ..self.entry.clone()
        }
    }
}

/// `path: err` for a workspace tab that could not be opened, cut for the status bar.
fn skipped_tab_note(path: &Path, err: &nybble_core::CoreError) -> String {
    let shown = truncate_chars(&path.display().to_string(), 96);
    format!("{shown}: {err}")
}

/// Tabs a workspace file lists beyond the [`MAX_WORKSPACE_TABS`] it opens, kept so that saving over
/// that same file does not silently drop them.
struct UnopenedWorkspaceTabs {
    /// The workspace file they come from, see [`file_identity`].
    source: PathBuf,
    /// At most [`MAX_UNOPENED_WORKSPACE_TABS`], with absolute paths. One is forgotten once its
    /// file is opened in a tab: the tab then stands for it (see
    /// [`NybbleApp::adopt_unopened_workspace_tab`]).
    tabs: Vec<WorkspaceTab>,
    /// How many more the file lists: a save over it drops them.
    dropped: usize,
}

impl UnopenedWorkspaceTabs {
    /// Forgets those whose file is one of `open`, and returns them in the order listed.
    fn forget_open(&mut self, open: &OpenFiles) -> Vec<WorkspaceTab> {
        self.tabs
            .extract_if(.., |tab| open.contains(&tab.path))
            .collect()
    }
}

/// Files open in tabs, for telling whether a workspace entry names one of them. An entry is
/// resolved on disk (see [`file_identity`]) only when its file name is that of an open file: a
/// workspace may come from someone else, and resolving a path it lists can reach a network share.
struct OpenFiles {
    /// The [`file_identity`] of each.
    identities: HashSet<PathBuf>,
    /// The file name of each, as given and as resolved (see [`file_name_key`]).
    names: HashSet<String>,
}

impl OpenFiles {
    fn new<'a>(paths: impl IntoIterator<Item = &'a Path>) -> Self {
        let mut open = Self {
            identities: HashSet::new(),
            names: HashSet::new(),
        };
        for path in paths {
            let identity = file_identity(path);
            open.names.extend(file_name_key(path));
            open.names.extend(file_name_key(&identity));
            open.identities.insert(identity);
        }
        open
    }

    /// Whether `path` may name one of the files: whether it has the file name of one. Cheap, as
    /// nothing is resolved on disk; [`Self::contains`] tells for sure.
    fn may_contain(&self, path: &Path) -> bool {
        file_name_key(path).is_some_and(|name| self.names.contains(&name))
    }

    /// Whether `path` names one of the files.
    fn contains(&self, path: &Path) -> bool {
        self.may_contain(path) && self.identities.contains(&file_identity(path))
    }
}

/// The file name of `path` in lower case, so that it also matches on file systems that ignore case.
fn file_name_key(path: &Path) -> Option<String> {
    path.file_name()
        .map(|name| name.to_string_lossy().to_lowercase())
}

struct TabSnapshot {
    doc: Document,
    tab_title: Option<String>,
    parsed: ParsedDocument,
    needs_parse: bool,
    needs_minimap: bool,
    spans: Vec<RegionSpan>,
    expanded_nodes: HashSet<u64>,
    explicit_schema: Option<Arc<SchemaSpec>>,
    explicit_schema_path: Option<PathBuf>,
    explicit_format: Option<FormatKind>,
    hovered_point: Option<Point>,
    hovered_offset: Option<u64>,
    diff: Option<DiffSession>,
    split: Option<SplitPane>,
    top_row: u64,
    cursor: u64,
    selection_anchor: Option<u64>,
    selection: Option<(u64, u64)>,
    active_pane: ActivePane,
    nibble_low: bool,
    edit_mode: EditMode,
    inspector_edit: Option<(InspectorField, String)>,
    node_edit: Option<ActiveNodeEdit>,
    base_address: u64,
    minimap_buckets: Vec<MinimapBucket>,
    selection_stats: Option<(u64, u64, u64, Box<ByteStats>)>,
    file_stats_requested: bool,
    stats_notice: Option<String>,
    external_change_detected: bool,
    watch_mode: bool,
    watch_reload_count: usize,
    watch_delta: Option<WatchDeltaSummary>,
    watch_prev_doc: Option<Document>,
    bookmarks: Vec<Bookmark>,
    bookmark_input: String,
    bookmark_color: BookmarkColor,
    find_results: Option<Vec<SearchMatch>>,
    extracted_strings: Option<(Vec<ExtractedString>, bool)>,
    results_tab: ResultsTab,
    results_filter: String,
    results_open: bool,
    nav_back: Vec<JumpEntry>,
    nav_forward: Vec<JumpEntry>,
    status_message: String,
}

pub struct SplitPane {
    renderer: HexGridRenderer,
    rendered_grid: RenderedGrid,
    top_row: u64,
    cursor: u64,
    selection: Option<(u64, u64)>,
    selection_anchor: Option<u64>,
    hovered_point: Option<Point>,
    hovered_offset: Option<u64>,
}

pub struct DiffSession {
    right_doc: Document,
    right_label: String,
    is_unsaved_diff: bool,
    right_renderer: HexGridRenderer,
    right_rendered_grid: RenderedGrid,
    right_top_row: u64,
    right_cursor: u64,
    right_selection: Option<(u64, u64)>,
    right_selection_anchor: Option<u64>,
    right_hovered_point: Option<Point>,
    right_hovered_offset: Option<u64>,
    mode: DiffMode,
    result: Option<DiffResult>,
    left_diff_spans: Vec<DiffSpan>,
    right_diff_spans: Vec<DiffSpan>,
    active_hunk: Option<usize>,
    hunks_drawer_open: bool,
    sync_scroll: bool,
    diff_gen: u64,
    diff_left_epoch: u64,
    diff_cancel: Option<Arc<AtomicBool>>,
}

pub struct NybbleApp {
    doc: Document,
    parsed: ParsedDocument,
    spans: Vec<RegionSpan>,
    expanded_nodes: HashSet<u64>,
    parse_gen: u64,
    parse_pending: bool,
    schema_registry: SchemaRegistry,
    /// Built-in schemas currently registered in `schema_registry` (see `is_builtin`).
    builtin_schemas: Vec<Arc<SchemaSpec>>,
    explicit_schema: Option<Arc<SchemaSpec>>,
    explicit_schema_path: Option<PathBuf>,
    explicit_format: Option<FormatKind>,
    cli_schema_dir: Option<PathBuf>,
    tabs_before: Vec<TabSnapshot>,
    tabs_after: Vec<TabSnapshot>,
    hovered_point: Option<Point>,
    hovered_offset: Option<u64>,
    diff: Option<DiffSession>,
    split: Option<SplitPane>,

    config_dir: Option<PathBuf>,
    config: AppConfig,
    theme_mode: ThemeMode,
    /// `--read-only`: every workspace loaded in this run opens its tabs read-only.
    launch_read_only: bool,
    /// The tabs the workspace file last loaded lists but did not open, for a later save to that
    /// same file.
    unopened_workspace_tabs: Option<UnopenedWorkspaceTabs>,

    window_id: Option<window::Id>,
    window_size: Size,
    scale_factor: f32,

    grid_config: HexGridConfig,
    renderer: HexGridRenderer,
    rendered_grid: RenderedGrid,
    top_row: u64,
    cursor: u64,
    selection_anchor: Option<u64>,
    selection: Option<(u64, u64)>,
    active_pane: ActivePane,
    nibble_low: bool,
    edit_mode: EditMode,
    endianness: Endianness,

    active_bar: ActiveBar,
    goto_input: String,
    search_input: String,
    replace_input: String,
    search_mode: SearchMode,
    search_case_sensitive: bool,
    shift_held: bool,
    open_menu: Option<TopMenu>,
    context_menu: Option<ContextMenuState>,
    command_palette_open: bool,
    command_palette_query: String,
    command_palette_selected: usize,
    tab_title: Option<String>,
    untitled_counter: usize,

    inspector_edit: Option<(InspectorField, String)>,
    node_edit: Option<ActiveNodeEdit>,
    base_address: u64,
    base_address_input: String,
    select_start_input: String,
    select_len_input: String,
    select_by_end: bool,
    nav_back: Vec<JumpEntry>,
    nav_forward: Vec<JumpEntry>,
    split_chunk_input: String,
    minimap_buckets: Vec<MinimapBucket>,
    minimap_pending: bool,
    minimap_gen: u64,
    minimap_cancel: Option<Arc<AtomicBool>>,
    results_filter_focused: bool,
    selection_stats: Option<(u64, u64, u64, Box<ByteStats>)>,
    file_stats_requested: bool,
    stats_gen: u64,
    stats_cancel: Option<Arc<AtomicBool>>,
    stats_notice: Option<String>,
    histogram_log_scale: bool,
    histogram_hover: Option<u8>,
    external_change_detected: bool,
    /// How the active document's file changed on disk, as last probed for the banner.
    external_change: ExternalChange,
    watch_mode: bool,
    watch_reload_count: usize,
    watch_delta: Option<WatchDeltaSummary>,
    watch_prev_doc: Option<Document>,
    watch_delta_gen: u64,
    bookmarks: Vec<Bookmark>,
    bookmark_input: String,
    bookmark_color: BookmarkColor,
    find_results: Option<Vec<SearchMatch>>,
    extracted_strings: Option<(Vec<ExtractedString>, bool)>,
    results_tab: ResultsTab,
    results_filter: String,
    results_open: bool,
    fill_mode: FillModeChoice,
    fill_pattern_kind: FillPatternKind,
    fill_pattern_input: String,
    fill_count_input: String,
    transform_choice: TransformChoice,
    transform_param_input: String,
    strings_min_len: String,
    strings_ascii: bool,
    strings_utf16_le: bool,
    strings_utf16_be: bool,
    crc_preset: CrcPresetChoice,
    crc_width: String,
    crc_poly: String,
    crc_init: String,
    crc_xorout: String,
    crc_refin: bool,
    crc_refout: bool,
    crc_result: Option<String>,

    op_gen: u64,
    /// `(epoch before, epoch after)` of the last save that rebound the active document
    /// without changing its bytes; see [`NybbleApp::doc_epoch_is_current`].
    saved_epoch_alias: Option<(u64, u64)>,
    active_cancel: Option<Arc<AtomicBool>>,
    active_progress: Option<OpProgress>,
    /// Generation of the background save of the active document until that save reports
    /// back, even after it was cancelled; see [`NybbleApp::save_in_progress`].
    save_in_flight: Option<u64>,
    pending_confirm: Option<PendingAction>,
    after_save_action: Option<PendingAction>,
    integrity_checklist: Option<IntegrityChecklistState>,
    /// What the check before the last save left unchecked, for the status once the file is saved.
    save_not_checked: Option<String>,
    schema_manager_open: bool,
    settings_open: bool,
    installed_schemas: Vec<InstalledSchemaEntry>,
    schema_load_errors: Vec<String>,
    last_ksy_warnings: Vec<String>,
    schema_create_name: String,
    status_message: String,
    /// Why the last-session file could not be written when it was last due, shown after the status
    /// message (see [`Self::status_text`]) until it can be written again. Kept apart from the
    /// status message, which each tab keeps its own of, so that it is shown once whichever tab
    /// is active.
    last_session_note: Option<String>,
}

impl NybbleApp {
    pub fn boot(cfg: LaunchConfig) -> (Self, Task<Message>) {
        let (mut config, config_warning) =
            match cfg.config_dir.as_deref().map(AppConfig::load_from_dir) {
                Some(loaded) => (loaded.value, loaded.warning),
                None => (AppConfig::default(), None),
            };
        let theme_mode = config.theme;
        let bytes_per_row = cfg.bytes_per_row.unwrap_or(config.bytes_per_row);
        let byte_group = match cfg.byte_group.unwrap_or(config.byte_group) {
            1 | 2 | 4 | 8 => cfg.byte_group.unwrap_or(config.byte_group),
            _ => 1,
        };
        let decimal_offsets = config.decimal_offsets;
        let text_encoding = config.text_encoding;
        let endianness: Endianness = config.endianness.into();
        let initial_ro = cfg.read_only || config.default_read_only;
        let initial_edit_mode: EditMode = config.default_edit_mode.into();
        let page_cache_bytes = config.memory_profile.page_cache_bytes();
        let max_undo_steps = config.memory_profile.max_undo_steps();

        let first_file = cfg.files.first();
        let (doc, mut status_message, opened_cleanly) = match first_file {
            Some(path) => {
                match open_regular_file(path, initial_ro, page_cache_bytes, max_undo_steps) {
                    Ok(d) => {
                        let msg = format!("Opened {} ({} bytes)", path.display(), d.len());
                        (d, msg, true)
                    }
                    Err(err) => {
                        let mut d = Document::from_bytes(demo_png_bytes(), true);
                        d.set_page_cache_bytes(page_cache_bytes);
                        d.set_max_undo_steps(max_undo_steps);
                        (
                            d,
                            format!(
                                "Failed to open {}: {} (loaded demo buffer)",
                                status_path_text(path),
                                status_error_text(&err)
                            ),
                            false,
                        )
                    }
                }
            }
            None => {
                let mut d = Document::from_bytes(demo_png_bytes(), initial_ro);
                d.set_page_cache_bytes(page_cache_bytes);
                d.set_max_undo_steps(max_undo_steps);
                (
                    d,
                    "Demo buffer loaded (Open a file or drag-and-drop onto window)".to_owned(),
                    false,
                )
            }
        };

        let mut initial_bookmarks = Vec::new();
        if opened_cleanly && let Some(path) = first_file {
            config.record_recent(path);
            if let Some(cfg_dir) = &cfg.config_dir {
                let loaded = load_file_bookmarks(cfg_dir, path);
                initial_bookmarks = loaded.value;
                append_status_note(&mut status_message, loaded.warning.as_deref());
            }
        }

        let mut tabs_after = Vec::new();
        // The first of these files that fails to open is named, later ones are counted: a long
        // command line can name many paths.
        let mut failed = 0usize;
        for extra_path in cfg.files.iter().skip(1) {
            match open_regular_file(extra_path, initial_ro, page_cache_bytes, max_undo_steps) {
                Ok(extra_doc) => {
                    config.record_recent(extra_path);
                    let extra_msg = format!(
                        "Opened {} ({} bytes)",
                        extra_path.display(),
                        extra_doc.len()
                    );
                    let mut snap = TabSnapshot::new_empty(extra_doc, cfg.format, extra_msg);
                    snap.edit_mode = initial_edit_mode;
                    if let Some(cfg_dir) = &cfg.config_dir {
                        let loaded = load_file_bookmarks(cfg_dir, extra_path);
                        snap.bookmarks = loaded.value;
                        append_status_note(&mut status_message, loaded.warning.as_deref());
                    }
                    tabs_after.push(snap);
                }
                Err(_) if failed > 0 => failed += 1,
                Err(err) => {
                    failed = 1;
                    status_message = format!(
                        "{status_message} | Failed to open {}: {}",
                        status_path_text(extra_path),
                        status_error_text(&err)
                    );
                }
            }
        }
        if failed > 1 {
            let more = failed - 1;
            status_message = format!("{status_message} | {more} more file(s) failed to open");
        }
        if let Some(dir) = &cfg.config_dir
            && (opened_cleanly || !tabs_after.is_empty())
        {
            let _ = config.save_to_dir(dir);
        }

        let doc_len = doc.len();
        let (initial_cursor, boot_offset_err) = match cfg.offset.as_deref() {
            Some(raw) => match resolve_goto_offset(raw, 0, doc_len, cfg.base_address) {
                Ok(off) => (off, None),
                Err(e) => (0, Some(e)),
            },
            None => (0, None),
        };
        if let Some(err) = boot_offset_err {
            status_message = format!(
                "{status_message} | Offset error: {}",
                status_error_text(&err)
            );
        }

        let watch_mode = cfg.watch && doc.path().is_some();
        if watch_mode {
            status_message = format!("{status_message} | Watch ON");
        }

        let initial_size = Size::new(1280.0, 820.0);
        let has_tab_bar = !tabs_after.is_empty();
        let vis_rows = visible_rows_for_window(
            initial_size.height,
            ActiveBar::None,
            config.font_size,
            WindowLayoutFlags {
                has_tab_bar,
                ..WindowLayoutFlags::default()
            },
        );
        let mut grid_config =
            HexGridConfig::with_scale_and_font(bytes_per_row, vis_rows, 1, config.font_size);
        grid_config.decimal_offsets = decimal_offsets;
        grid_config.byte_group = byte_group;
        grid_config.base_address = cfg.base_address;
        grid_config.text_encoding = text_encoding;
        grid_config.lowercase_hex = config.lowercase_hex;
        grid_config.dim_null_bytes = config.dim_null_bytes;
        grid_config.show_structure_tints = config.show_structure_tints;
        grid_config.show_text_column = config.show_text_column;
        let max_top = total_rows_for(doc_len, grid_config.bytes_per_row)
            .saturating_sub(grid_config.visible_rows as u64);
        let top_row = (initial_cursor / (grid_config.bytes_per_row as u64)).min(max_top);

        let mut renderer = HexGridRenderer::new();
        let state = HexGridState {
            top_row,
            cursor: initial_cursor,
            selection: None,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: initial_edit_mode,
        };
        let rendered_grid = renderer.render_with_overlays(
            &doc,
            &[],
            GridOverlays {
                palette: GridPalette::for_mode(theme_mode),
                ..Default::default()
            },
            &grid_config,
            &state,
        );

        let mut schema_registry = SchemaRegistry::new();
        let mut installed_schemas = Vec::new();
        let mut schema_load_errors = Vec::new();
        if let Some(cfg_dir) = &cfg.config_dir {
            let user_dir = user_schemas_dir(cfg_dir);
            if user_dir.is_dir() {
                let (loaded, errs) = schema_registry.load_dir_lenient_with_paths(&user_dir);
                if !loaded.is_empty() {
                    status_message = format!("{status_message} | {} user schema(s)", loaded.len());
                }
                if !errs.is_empty() {
                    status_message =
                        format!("{status_message} | {} user schema warning(s)", errs.len());
                }
                installed_schemas = InstalledSchemaEntry::catalog(loaded);
                schema_load_errors = errs;
            }
        }

        let mut explicit_schema = None;
        let mut explicit_schema_path = None;
        let mut cli_schema_dir = None;
        if let Some(schema_path) = &cfg.schema {
            if schema_path.is_dir() {
                let (loaded, errs) = schema_registry.load_dir_lenient(schema_path);
                cli_schema_dir = Some(schema_path.clone());
                if errs.is_empty() {
                    status_message = format!("{status_message} | Loaded {loaded} schema(s)");
                } else {
                    status_message = format!(
                        "{status_message} | Loaded {loaded} schema(s), {} error(s)",
                        errs.len()
                    );
                }
            } else {
                match schema_registry.load_file(schema_path) {
                    Ok(spec) => {
                        status_message = format!("{status_message} | Schema: {}", spec.name);
                        explicit_schema = Some(spec);
                        explicit_schema_path = Some(schema_path.clone());
                    }
                    Err(e) => {
                        status_message = format!(
                            "{status_message} | Schema load error: {}",
                            status_error_text(&e)
                        );
                    }
                }
            }
        }
        // Built-ins go last: loaded schemas replace them by id and are matched first.
        let builtin_schemas = append_builtin_schemas(&mut schema_registry);

        let mut app = Self {
            doc,
            parsed: ParsedDocument::empty(),
            spans: Vec::new(),
            expanded_nodes: HashSet::new(),
            parse_gen: 1,
            parse_pending: false,
            schema_registry,
            builtin_schemas,
            explicit_schema,
            explicit_schema_path,
            explicit_format: cfg.format,
            cli_schema_dir,
            tabs_before: Vec::new(),
            tabs_after,
            hovered_point: None,
            hovered_offset: None,
            diff: None,
            split: None,
            config_dir: cfg.config_dir,
            config,
            theme_mode,
            launch_read_only: cfg.read_only,
            unopened_workspace_tabs: None,
            window_id: None,
            window_size: initial_size,
            scale_factor: 1.0,
            grid_config,
            renderer,
            rendered_grid,
            top_row,
            cursor: initial_cursor,
            selection_anchor: None,
            selection: None,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: initial_edit_mode,
            endianness,
            active_bar: ActiveBar::None,
            goto_input: String::new(),
            select_start_input: "0x0".to_owned(),
            select_len_input: "256".to_owned(),
            select_by_end: false,
            nav_back: Vec::new(),
            nav_forward: Vec::new(),
            search_input: String::new(),
            replace_input: String::new(),
            search_mode: SearchMode::Hex,
            search_case_sensitive: false,
            shift_held: false,
            open_menu: None,
            context_menu: None,
            command_palette_open: false,
            command_palette_query: String::new(),
            command_palette_selected: 0,
            tab_title: None,
            untitled_counter: 0,
            inspector_edit: None,
            node_edit: None,
            base_address: cfg.base_address,
            base_address_input: if cfg.base_address != 0 {
                format!("0x{:X}", cfg.base_address)
            } else {
                "0x0".to_owned()
            },
            split_chunk_input: "65536".to_owned(),
            minimap_buckets: Vec::new(),
            minimap_pending: false,
            minimap_gen: 0,
            minimap_cancel: None,
            results_filter_focused: false,
            selection_stats: None,
            file_stats_requested: false,
            stats_gen: 0,
            stats_cancel: None,
            stats_notice: None,
            histogram_log_scale: true,
            histogram_hover: None,
            external_change_detected: false,
            external_change: ExternalChange::None,
            watch_mode,
            watch_reload_count: 0,
            watch_delta: None,
            watch_prev_doc: None,
            watch_delta_gen: 0,
            bookmarks: initial_bookmarks,
            bookmark_input: String::new(),
            bookmark_color: BookmarkColor::Amber,
            find_results: None,
            extracted_strings: None,
            results_tab: ResultsTab::Matches,
            results_filter: String::new(),
            results_open: false,
            fill_mode: FillModeChoice::FillSelection,
            fill_pattern_kind: FillPatternKind::Hex,
            fill_pattern_input: "00".to_owned(),
            fill_count_input: "16".to_owned(),
            transform_choice: TransformChoice::Xor,
            transform_param_input: "FF".to_owned(),
            strings_min_len: "4".to_owned(),
            strings_ascii: true,
            strings_utf16_le: true,
            strings_utf16_be: false,
            crc_preset: CrcPresetChoice::Crc32Ieee,
            crc_width: "32".to_owned(),
            crc_poly: "0x04C11DB7".to_owned(),
            crc_init: "0xFFFFFFFF".to_owned(),
            crc_xorout: "0xFFFFFFFF".to_owned(),
            crc_refin: true,
            crc_refout: true,
            crc_result: None,
            op_gen: 0,
            saved_epoch_alias: None,
            active_cancel: None,
            active_progress: None,
            save_in_flight: None,
            pending_confirm: None,
            after_save_action: None,
            integrity_checklist: None,
            save_not_checked: None,
            schema_manager_open: false,
            settings_open: false,
            installed_schemas,
            schema_load_errors,
            last_ksy_warnings: Vec::new(),
            schema_create_name: String::new(),
            status_message,
            last_session_note: None,
        };

        if !app.bookmarks.is_empty() {
            app.refresh_grid();
        }
        // The settings warning is appended last so that loading a workspace cannot hide it.
        if let Some(ws_path) = &cfg.workspace {
            let (_loaded, ws_task) = app.load_workspace_now(ws_path);
            append_status_note(&mut app.status_message, config_warning.as_deref());
            return (app, ws_task);
        }
        if cfg.files.is_empty()
            && cfg.diff.is_none()
            && app.config.restore_last_session
            && let Some(dir) = &app.config_dir
        {
            let sess_path = last_session_path(dir);
            if sess_path.is_file() {
                let (loaded, ws_task) = app.load_workspace_now(&sess_path);
                if loaded {
                    append_status_note(&mut app.status_message, config_warning.as_deref());
                    return (app, ws_task);
                }
                // Moved out of the way of this session's own, but not deleted: its files may come
                // back, and a file this version cannot read may hold a session worth keeping.
                let note = match move_aside(&sess_path) {
                    Ok(copy) => format!("Last session kept as {}", copy.display()),
                    Err(err) => format!("Last session file could not be kept aside: {err}"),
                };
                append_status_note(&mut app.status_message, Some(&note));
            }
        }
        let mut tasks = vec![app.spawn_parse_task(), app.spawn_minimap_task()];
        if let Some(diff_path) = &cfg.diff {
            match open_regular_file(diff_path, true, page_cache_bytes, None) {
                Ok(right_doc) => {
                    let label = format!("Target (Right): {}", diff_path.display());
                    app.init_diff_session(right_doc, label, false);
                    tasks.push(app.spawn_diff_task());
                }
                Err(err) => {
                    app.status_message =
                        format!("{} | Diff open failed: {err}", app.status_message);
                }
            }
        }
        append_status_note(&mut app.status_message, config_warning.as_deref());
        (app, Task::batch(tasks))
    }

    pub fn title(&self) -> String {
        let name = tab_label(&self.doc, self.tab_title.as_deref());
        let dirty = if self.doc.is_dirty() { " *" } else { "" };
        let ro = if self.doc.read_only() { " [RO]" } else { "" };
        let watched = if self.watch_mode { " [WATCH]" } else { "" };
        if self.tab_count() > 1 {
            format!(
                "Nybble — {name}{dirty}{ro}{watched} ({}/{})",
                self.active_tab_index() + 1,
                self.tab_count()
            )
        } else {
            format!("Nybble — {name}{dirty}{ro}{watched}")
        }
    }

    pub fn theme(&self) -> Theme {
        theme::iced_theme(self.theme_mode)
    }

    pub fn subscription(&self) -> Subscription<Message> {
        let mut subs = vec![
            iced::event::listen_with(|event, status, _window| match event {
                iced::Event::Keyboard(ref kb)
                    if status == iced::event::Status::Ignored
                        || matches!(
                            kb,
                            keyboard::Event::ModifiersChanged(_)
                                | keyboard::Event::KeyPressed {
                                    key: Key::Named(
                                        Named::Escape | Named::ArrowUp | Named::ArrowDown
                                    ),
                                    ..
                                }
                        )
                        || matches!(
                            kb,
                            keyboard::Event::KeyPressed {
                                key: Key::Character(c),
                                modifiers,
                                ..
                            } if (modifiers.command() || modifiers.control())
                                && (c.eq_ignore_ascii_case("k")
                                    || c.as_str() == ","
                                    || (modifiers.shift() && c.eq_ignore_ascii_case("p")))
                        ) =>
                {
                    if let iced::Event::Keyboard(kb_ev) = event {
                        Some(Message::KeyboardEvent(kb_ev))
                    } else {
                        None
                    }
                }
                _ => None,
            }),
            window::events().map(|(id, ev)| Message::WindowEvent(id, ev)),
        ];
        if self.watch_mode {
            subs.push(Subscription::run_with(
                self.config.watch_poll_ms,
                watch_tick_stream_for_ms,
            ));
        }
        Subscription::batch(subs)
    }

    pub fn update(&mut self, message: Message) -> Task<Message> {
        match message {
            Message::GridPressed(pos) => {
                self.open_menu = None;
                self.context_menu = None;
                self.command_palette_open = false;
                self.results_filter_focused = false;
                self.hovered_point = None;
                self.hovered_offset = None;
                if let Some((off, pane)) = self.renderer.hit_test(
                    pos.x,
                    pos.y,
                    &self.grid_config,
                    self.top_row,
                    self.doc.len(),
                ) {
                    self.cursor = off;
                    self.active_pane = pane;
                    self.nibble_low = false;
                    self.inspector_edit = None;
                    self.node_edit = None;
                    self.selection_anchor = Some(off);
                    self.selection = None;
                    self.refresh_grid();
                    return self.refresh_selection_stats();
                }
                Task::none()
            }
            Message::GridRightPressed { local, window } => {
                self.open_menu = None;
                self.command_palette_open = false;
                self.results_filter_focused = false;
                if let Some((off, pane)) = self.renderer.hit_test(
                    local.x,
                    local.y,
                    &self.grid_config,
                    self.top_row,
                    self.doc.len(),
                ) {
                    let inside_sel = self
                        .selection
                        .map(|(a, b)| off >= a.min(b) && off <= a.max(b))
                        .unwrap_or(false);
                    if inside_sel {
                        self.active_pane = pane;
                    } else {
                        self.cursor = off;
                        self.active_pane = pane;
                        self.selection = None;
                        self.selection_anchor = None;
                        self.nibble_low = false;
                        self.inspector_edit = None;
                        self.node_edit = None;
                    }
                    self.context_menu = Some(ContextMenuState {
                        position: window,
                        target: ContextMenuTarget::Primary { offset: off, pane },
                    });
                    self.refresh_grid();
                    return self.refresh_selection_stats();
                } else if self.doc.is_empty() {
                    self.context_menu = Some(ContextMenuState {
                        position: window,
                        target: ContextMenuTarget::Primary {
                            offset: 0,
                            pane: self.active_pane,
                        },
                    });
                } else {
                    self.context_menu = None;
                }
                Task::none()
            }
            Message::GridDragged(pos) => {
                self.results_filter_focused = false;
                self.hovered_point = None;
                self.hovered_offset = None;
                if let Some((off, _)) = self.renderer.hit_test(
                    pos.x,
                    pos.y,
                    &self.grid_config,
                    self.top_row,
                    self.doc.len(),
                ) {
                    let anchor = self.selection_anchor.unwrap_or(self.cursor);
                    self.cursor = off;
                    self.inspector_edit = None;
                    self.node_edit = None;
                    self.selection = Some((anchor.min(off), anchor.max(off)));
                    self.refresh_grid();
                    return self.refresh_selection_stats();
                }
                Task::none()
            }
            Message::GridScrolled(dy) => {
                let delta_rows = if dy > 0.0 {
                    -(dy.ceil() as i64)
                } else {
                    (-dy).ceil() as i64
                };
                self.scroll_by_rows(delta_rows);
                if let Some(diff) = &mut self.diff
                    && diff.sync_scroll
                {
                    let right_max =
                        total_rows_for(diff.right_doc.len(), self.grid_config.bytes_per_row)
                            .saturating_sub(self.grid_config.visible_rows as u64);
                    diff.right_top_row =
                        scroll_row_value(diff.right_top_row, delta_rows, right_max);
                    self.refresh_right_grid();
                }
                self.refresh_hover();
                self.refresh_grid();
                Task::none()
            }
            Message::GridHovered(maybe_pos) => {
                self.hovered_point = maybe_pos;
                self.refresh_hover();
                Task::none()
            }
            Message::ScrollbarMoved(new_top) => {
                self.context_menu = None;
                let max_top = self.max_top_row();
                self.top_row = new_top.min(max_top);
                if let Some(diff) = &mut self.diff
                    && diff.sync_scroll
                {
                    let right_max =
                        total_rows_for(diff.right_doc.len(), self.grid_config.bytes_per_row)
                            .saturating_sub(self.grid_config.visible_rows as u64);
                    diff.right_top_row = new_top.min(right_max);
                    self.refresh_right_grid();
                }
                self.refresh_hover();
                self.refresh_grid();
                Task::none()
            }
            Message::KeyboardEvent(event) => self.handle_key_event(event),
            Message::WindowEvent(id, ev) => match ev {
                window::Event::Opened { size, .. } => {
                    self.window_id = Some(id);
                    self.window_size = size;
                    self.recompute_grid_layout();
                    window::scale_factor(id).map(Message::ScaleFactorChanged)
                }
                window::Event::Resized(size) => {
                    self.open_menu = None;
                    self.context_menu = None;
                    self.window_id = Some(id);
                    self.window_size = size;
                    self.recompute_grid_layout();
                    Task::none()
                }
                window::Event::Unfocused => {
                    self.open_menu = None;
                    self.context_menu = None;
                    self.command_palette_open = false;
                    Task::none()
                }
                window::Event::Rescaled(factor) => {
                    self.apply_scale_factor(factor);
                    Task::none()
                }
                window::Event::Focused => {
                    if self.watch_mode {
                        return self.poll_watched_file();
                    }
                    if self.probe_external_change() && !self.external_change_detected {
                        self.external_change_detected = true;
                        self.recompute_grid_layout();
                        self.status_message =
                            "File changed on disk — reload or keep current buffer".to_owned();
                    }
                    Task::none()
                }
                window::Event::FileDropped(path) => self.request_open_path(path),
                window::Event::CloseRequested => {
                    self.close_all_modals();
                    if self.save_in_progress() {
                        self.after_save_action = Some(PendingAction::CloseWindow(id));
                        self.status_message = "Finishing save before closing...".to_owned();
                        Task::none()
                    } else {
                        self.close_window_or_ask_to_save(id)
                    }
                }
                _ => Task::none(),
            },
            Message::ScaleFactorChanged(factor) => {
                self.apply_scale_factor(factor);
                Task::none()
            }
            Message::ToggleEditMode => {
                self.edit_mode = match self.edit_mode {
                    EditMode::Overwrite => EditMode::Insert,
                    EditMode::Insert => EditMode::Overwrite,
                };
                self.nibble_low = false;
                self.refresh_grid();
                Task::none()
            }
            Message::ToggleEndianness => {
                self.endianness = self.endianness.toggled();
                self.config.endianness = self.endianness.into();
                self.save_config();
                Task::none()
            }
            Message::SetBytesPerRow(bpr) => {
                self.grid_config = self.grid_config.with_preserved_flags(
                    bpr,
                    self.grid_config.visible_rows,
                    self.grid_config.render_scale,
                );
                self.config.bytes_per_row = bpr;
                self.save_config();
                let max_top = self.max_top_row();
                self.top_row = (self.cursor / (bpr as u64)).min(max_top);
                self.ensure_cursor_visible();
                if let Some(split) = &mut self.split {
                    split.top_row = (split.cursor / (bpr as u64)).min(max_top);
                }
                if let Some(diff) = &mut self.diff {
                    diff.right_top_row = diff.right_cursor / (bpr as u64);
                    let right_max = total_rows_for(diff.right_doc.len(), bpr)
                        .saturating_sub(self.grid_config.visible_rows as u64);
                    diff.right_top_row = diff.right_top_row.min(right_max);
                }
                self.refresh_hover();
                self.refresh_grid();
                self.refresh_right_grid();
                Task::none()
            }
            Message::ToggleBar(bar) => self.toggle_bar(bar),
            Message::GoToInputChanged(val) => {
                self.goto_input = val;
                Task::none()
            }
            Message::SubmitGoTo => {
                match resolve_goto_target(
                    &self.goto_input,
                    self.cursor,
                    self.doc.len(),
                    self.base_address,
                ) {
                    Ok(GoToTarget::Offset(target)) => {
                        self.jump_to(target, None);
                        self.active_bar = ActiveBar::None;
                        self.recompute_grid_layout();
                        if self.base_address != 0 {
                            let va = self.base_address.wrapping_add(target);
                            self.status_message = format!("Jumped to 0x{target:X} (VA 0x{va:X})");
                        } else {
                            self.status_message = format!("Jumped to 0x{target:X} ({target})");
                        }
                        return self.refresh_selection_stats();
                    }
                    Ok(GoToTarget::Range {
                        start,
                        end_inclusive,
                    }) => {
                        let len = end_inclusive - start + 1;
                        self.jump_to(start, Some((start, end_inclusive)));
                        self.active_bar = ActiveBar::None;
                        self.recompute_grid_layout();
                        self.status_message =
                            format!("Selected 0x{start:X}..=0x{end_inclusive:X} ({len} B)");
                        return self.refresh_selection_stats();
                    }
                    Err(e) => {
                        self.status_message = format!("Go-To error: {}", status_error_text(&e));
                    }
                }
                Task::none()
            }
            Message::SelectStartInputChanged(val) => {
                self.select_start_input = val;
                Task::none()
            }
            Message::SelectLenInputChanged(val) => {
                self.select_len_input = val;
                Task::none()
            }
            Message::ToggleSelectByEnd => {
                self.select_by_end = !self.select_by_end;
                Task::none()
            }
            Message::SubmitSelectRange => self.submit_select_range(),
            Message::NavigateBack => self.navigate_history(false),
            Message::NavigateForward => self.navigate_history(true),
            Message::FollowPointer { offset, width } => {
                let Some(raw) = self.read_pointer_value(offset, width) else {
                    self.status_message = format!(
                        "Need {} readable bytes at 0x{offset:X} to follow {} pointer",
                        width.byte_len(),
                        width.label()
                    );
                    return Task::none();
                };
                match self.resolve_pointer_target(raw) {
                    Ok((target, used_base)) => {
                        self.context_menu = None;
                        self.open_menu = None;
                        self.jump_to(target, None);
                        let end_lbl = if self.endianness == Endianness::Little {
                            "LE"
                        } else {
                            "BE"
                        };
                        let via_va = if used_base { " via VA base" } else { "" };
                        self.status_message = format!(
                            "Followed {} {end_lbl} pointer 0x{raw:X} -> 0x{target:X}{via_va}",
                            width.label()
                        );
                        self.refresh_selection_stats()
                    }
                    Err(err) => {
                        self.status_message = err;
                        Task::none()
                    }
                }
            }
            Message::SearchInputChanged(val) => {
                self.search_input = val;
                Task::none()
            }
            Message::ToggleSearchMode => {
                self.search_mode = match self.search_mode {
                    SearchMode::Hex => SearchMode::Utf8,
                    SearchMode::Utf8 => SearchMode::Utf16,
                    SearchMode::Utf16 => SearchMode::Number(TypedSearchKind::U32),
                    SearchMode::Number(_) => SearchMode::Regex,
                    SearchMode::Regex => SearchMode::Hex,
                };
                Task::none()
            }
            Message::ToggleCaseSensitive => {
                self.search_case_sensitive = !self.search_case_sensitive;
                Task::none()
            }
            Message::StartSearch(dir) => self.start_search(dir),
            Message::CancelActiveOp => {
                if let Some(flag) = self.active_cancel.take() {
                    flag.store(true, Ordering::Relaxed);
                }
                if let Some(flag) = self.stats_cancel.take() {
                    flag.store(true, Ordering::Relaxed);
                }
                if let Some(flag) = self.minimap_cancel.take() {
                    flag.store(true, Ordering::Relaxed);
                }
                if let Some(diff) = &mut self.diff
                    && let Some(flag) = diff.diff_cancel.take()
                {
                    flag.store(true, Ordering::Relaxed);
                    diff.diff_gen = diff.diff_gen.saturating_add(1);
                }
                self.op_gen = self.op_gen.saturating_add(1);
                self.stats_gen = self.stats_gen.saturating_add(1);
                self.minimap_gen = self.minimap_gen.saturating_add(1);
                self.minimap_pending = false;
                self.active_progress = None;
                self.after_save_action = None;
                self.status_message = "Operation cancelled".to_owned();
                Task::none()
            }
            Message::SearchProgress(generation, scanned, total) => {
                if generation == self.op_gen {
                    let label = self
                        .active_progress
                        .as_ref()
                        .map(|p| p.label.clone())
                        .unwrap_or_else(|| "Searching".to_owned());
                    self.active_progress = Some(OpProgress {
                        label,
                        current: scanned,
                        total,
                    });
                }
                Task::none()
            }
            Message::SearchCompleted {
                generation,
                match_len,
                wrapped,
                result,
            } => {
                if generation != self.op_gen {
                    return Task::none();
                }
                self.active_cancel = None;
                self.active_progress = None;
                match result {
                    Ok(Some(found)) => {
                        let sel = if match_len > 0 && found < self.doc.len() {
                            let end = found
                                .saturating_add(match_len as u64 - 1)
                                .min(self.doc.len() - 1);
                            Some((found, end))
                        } else {
                            None
                        };
                        self.jump_to(found, sel);
                        let wrap_note = if wrapped { " (wrapped)" } else { "" };
                        self.status_message = format!("Match at 0x{found:X} ({found}){wrap_note}");
                        return self.refresh_selection_stats();
                    }
                    Ok(None) => {
                        self.status_message = "No match found".to_owned();
                    }
                    Err(e) => {
                        self.status_message = e;
                    }
                }
                Task::none()
            }
            Message::ParsedCompleted(generation, parsed) => {
                if generation == self.parse_gen {
                    self.parse_pending = false;
                    self.parsed = parsed;
                    self.spans = self.parsed.collect_spans();
                    self.expanded_nodes.clear();
                    self.node_edit = None;
                    self.refresh_grid();
                }
                Task::none()
            }
            Message::TreeToggleExpand(node_id) => {
                if self.expanded_nodes.contains(&node_id) {
                    self.expanded_nodes.remove(&node_id);
                    self.node_edit = None;
                } else {
                    if self.parsed.expand_node(&self.doc, node_id) {
                        self.spans = self.parsed.collect_spans();
                        self.refresh_grid();
                    }
                    self.expanded_nodes.insert(node_id);
                }
                Task::none()
            }
            Message::TreeSelectNode { offset, length } => {
                let sel = if length > 0 && offset < self.doc.len() {
                    let end = offset
                        .saturating_add(length.saturating_sub(1))
                        .min(self.doc.len().saturating_sub(1));
                    Some((offset, end))
                } else {
                    None
                };
                self.jump_to(offset, sel);
                self.refresh_selection_stats()
            }
            Message::RequestOpenDialog => {
                if self.doc.is_dirty() {
                    self.pending_confirm = Some(PendingAction::OpenDialog);
                    self.recompute_grid_layout();
                    self.status_message = "Save changes before opening another file?".to_owned();
                    Task::none()
                } else {
                    pick_open_file_task()
                }
            }
            Message::OpenDialogPicked(Some(path)) => {
                let ro = self.config.default_read_only;
                self.load_file_now(path, ro)
            }
            Message::OpenDialogPicked(None) => Task::none(),
            Message::RequestSchemaDialog => pick_schema_file_task(),
            Message::SchemaDialogPicked(Some(path)) => {
                match self.schema_registry.load_file(&path) {
                    Ok(spec) => {
                        self.status_message = format!("Applied schema '{}'", spec.name);
                        self.explicit_schema = Some(spec);
                        self.explicit_schema_path = Some(path);
                        self.explicit_format = None;
                        self.spawn_parse_task()
                    }
                    Err(err) => {
                        self.status_message =
                            format!("Schema load failed: {}", status_error_text(&err));
                        Task::none()
                    }
                }
            }
            Message::SchemaDialogPicked(None) => Task::none(),
            Message::ClearExplicitSchema => {
                self.explicit_schema = None;
                self.explicit_schema_path = None;
                self.explicit_format = None;
                self.status_message = "Returned to automatic format detection".to_owned();
                self.spawn_parse_task()
            }
            Message::SetFormatOverride(maybe_fmt) => {
                self.explicit_format = maybe_fmt;
                if let Some(fmt) = maybe_fmt {
                    self.explicit_schema = None;
                    self.explicit_schema_path = None;
                    self.status_message = format!("Format override: {}", fmt.display_name());
                } else {
                    self.status_message = "Returned to automatic format detection".to_owned();
                }
                self.spawn_parse_task()
            }
            Message::RequestNewTabDialog => pick_new_tab_file_task(),
            Message::NewFile => self.create_new_file_tab(),
            Message::NewTabDialogPicked(Some(path)) => {
                let ro = self.config.default_read_only;
                self.open_path_in_new_tab(path, ro)
            }
            Message::NewTabDialogPicked(None) => Task::none(),
            Message::SwitchTab(idx) => self.switch_to_tab(idx),
            Message::NextTab => self.next_tab(),
            Message::PrevTab => self.prev_tab(),
            Message::RequestCloseTab(idx) => {
                if self.save_in_progress() {
                    self.status_message =
                        "Wait for active save to finish before closing tab".to_owned();
                    return Task::none();
                }
                if self.tab_count() <= 1 {
                    self.status_message = "Cannot close the last remaining tab".to_owned();
                    return Task::none();
                }
                if idx >= self.tab_count() {
                    return Task::none();
                }
                if idx != self.active_tab_index() {
                    let (_, is_dirty, _) = self.tab_header_info(idx);
                    if !is_dirty {
                        return self.close_tab_now(idx);
                    }
                    let switch_task = self.switch_to_tab(idx);
                    let active_idx = self.active_tab_index();
                    self.pending_confirm = Some(PendingAction::CloseTab(active_idx));
                    self.recompute_grid_layout();
                    self.status_message = "Save changes before closing tab?".to_owned();
                    return switch_task;
                }
                if self.doc.is_dirty() {
                    let active_idx = self.active_tab_index();
                    self.pending_confirm = Some(PendingAction::CloseTab(active_idx));
                    self.recompute_grid_layout();
                    self.status_message = "Save changes before closing tab?".to_owned();
                    Task::none()
                } else {
                    let active_idx = self.active_tab_index();
                    self.close_tab_now(active_idx)
                }
            }
            Message::RequestSaveAs => pick_save_file_task(),
            Message::SaveAsDialogPicked(Some(path)) => {
                if self.pre_save_check_stops(IntegrityChecklistTarget::SaveAs(path.clone())) {
                    return Task::none();
                }
                self.start_streaming_save(path)
            }
            Message::SaveAsDialogPicked(None) => {
                if self.after_save_action.take().is_some() {
                    self.status_message = "Save As cancelled".to_owned();
                }
                Task::none()
            }
            Message::ConfirmSaveAndContinue => {
                let Some(action) = self.pending_confirm.take() else {
                    return Task::none();
                };
                self.recompute_grid_layout();
                self.after_save_action = Some(action);
                self.perform_save()
            }
            Message::ConfirmDiscardAndContinue => {
                let Some(action) = self.pending_confirm.take() else {
                    return Task::none();
                };
                self.recompute_grid_layout();
                self.continue_pending_action(action, true)
            }
            Message::ConfirmCancel => {
                self.pending_confirm = None;
                self.after_save_action = None;
                self.recompute_grid_layout();
                self.status_message = "Cancelled".to_owned();
                Task::none()
            }
            Message::SaveProgress {
                generation,
                written,
                total,
            } => {
                if generation == self.op_gen {
                    let label = self
                        .active_progress
                        .as_ref()
                        .map(|p| p.label.clone())
                        .unwrap_or_else(|| "Saving".to_owned());
                    self.active_progress = Some(OpProgress {
                        label,
                        current: written,
                        total,
                    });
                }
                Task::none()
            }
            Message::SaveCompleted {
                generation,
                path,
                saved_epoch,
                result,
            } => {
                let in_flight = self.save_in_flight == Some(generation);
                if in_flight {
                    self.save_in_flight = None;
                }
                if generation == self.op_gen {
                    self.active_cancel = None;
                    self.active_progress = None;
                } else if !in_flight {
                    // A save of a document that is no longer the active one.
                    return Task::none();
                }
                // A window close requested after the user cancelled the save only waited for
                // the save to report back, and goes on whatever the save's result.
                let close_after_cancel = match self.after_save_action {
                    Some(PendingAction::CloseWindow(id)) if generation != self.op_gen => Some(id),
                    _ => None,
                };
                // A save cancelled by the user can still have completed; its result applies
                // all the same, so the document's dirty state matches its file.
                match result {
                    Ok(()) => {
                        let path_changed = self.doc.path() != Some(path.as_path());
                        match self.doc.finalize_saved_file(path.clone(), saved_epoch) {
                            Ok(true) => {
                                self.saved_epoch_alias = Some((saved_epoch, self.doc.edit_epoch()));
                                self.tab_title = None;
                                if path_changed {
                                    self.watch_delta = None;
                                    self.watch_prev_doc = None;
                                    self.watch_reload_count = 0;
                                }
                                if self.diff.as_ref().is_some_and(|d| d.is_unsaved_diff) {
                                    self.close_diff_session();
                                }
                                self.external_change_detected = false;
                                if !self.bookmarks.is_empty() {
                                    self.persist_active_bookmarks();
                                }
                                self.config.record_recent(&path);
                                self.save_config();
                                self.recompute_grid_layout();
                                self.refresh_grid();
                                self.status_message = format!("Saved {}", path.display());
                                let not_checked = self.save_not_checked.take();
                                append_status_note(
                                    &mut self.status_message,
                                    not_checked.as_deref(),
                                );
                                self.persist_last_session();
                                if let Some(action) = self.after_save_action.take() {
                                    return self.execute_pending_action(action);
                                }
                            }
                            Ok(false) => {
                                self.after_save_action = None;
                                self.status_message =
                                    "Saved earlier revision; newer edits remain unsaved".to_owned();
                            }
                            Err(err) => {
                                self.status_message = format!("Save finalize error: {err}");
                                self.after_save_action = None;
                            }
                        }
                    }
                    Err(e) => {
                        self.after_save_action = None;
                        self.raise_external_change_banner();
                        self.status_message = e;
                    }
                }
                match close_after_cancel {
                    Some(id) => {
                        self.close_all_modals();
                        self.close_window_or_ask_to_save(id)
                    }
                    None => Task::none(),
                }
            }
            Message::Undo => self.perform_undo(),
            Message::Redo => self.perform_redo(),
            Message::Save => self.perform_save(),
            Message::CopyAs(fmt) => {
                if self.doc.is_empty() {
                    self.status_message = "Document is empty".to_owned();
                    return Task::none();
                }
                let total_sel_len = self
                    .selection
                    .map(|(a, b)| a.max(b).saturating_sub(a.min(b)).saturating_add(1))
                    .unwrap_or(1);
                const MAX_CLIPBOARD_BYTES: usize = 64 * 1024;
                let bytes = self.selected_or_cursor_bytes(MAX_CLIPBOARD_BYTES);
                let start_off = self.selection.map(|(a, b)| a.min(b)).unwrap_or(self.cursor);
                let base_off = self.base_address.wrapping_add(start_off);
                let txt = if matches!(fmt, CopyFormat::HexDump | CopyFormat::MarkdownTable) {
                    format_hex_dump(
                        &bytes,
                        HexDumpOptions {
                            bytes_per_row: self.grid_config.bytes_per_row,
                            group_size: self.grid_config.effective_byte_group(),
                            base_address: base_off,
                            lowercase_hex: self.grid_config.lowercase_hex,
                            markdown: fmt == CopyFormat::MarkdownTable,
                        },
                    )
                } else {
                    format_bytes_at(&bytes, fmt, base_off)
                };
                if let Some(err) = copy_format_error(fmt, &txt) {
                    self.status_message = format!("Copy as {fmt:?} failed: {err}");
                    return Task::none();
                }
                let cap_note = if total_sel_len > MAX_CLIPBOARD_BYTES as u64 {
                    " (capped at 64 KiB; use File -> Export Hex Dump... for full selection)"
                } else {
                    ""
                };
                self.status_message =
                    format!("Copied {} byte(s) as {:?}{cap_note}", bytes.len(), fmt);
                clipboard::write(txt)
            }
            Message::RequestPaste => clipboard::read().map(Message::ClipboardPaste),
            Message::ClipboardPaste(maybe_text) => self.handle_clipboard_paste(maybe_text),
            Message::RequestDiffDialog => pick_diff_file_task(),
            Message::DiffFilePicked(Some(path)) => match self.open_doc_with_budget(&path, true) {
                Ok(right_doc) => {
                    let label = format!("Target (Right): {}", path.display());
                    self.init_diff_session(right_doc, label, false);
                    self.spawn_diff_task()
                }
                Err(err) => {
                    self.status_message = format!("Diff open failed: {err}");
                    Task::none()
                }
            },
            Message::DiffFilePicked(None) => Task::none(),
            Message::OpenUnsavedDiff => {
                if !self.doc.is_dirty() {
                    self.status_message = "Document has no unsaved edits to compare".to_owned();
                    return Task::none();
                }
                let right_doc = self.doc.original_document();
                let label = "Original Backing (Right)".to_owned();
                self.init_diff_session(right_doc, label, true);
                self.spawn_diff_task()
            }
            Message::CloseDiff => {
                self.close_diff_session();
                self.status_message = "Closed binary diff".to_owned();
                Task::none()
            }
            Message::CycleDiffMode => {
                let Some(diff) = &mut self.diff else {
                    return Task::none();
                };
                diff.mode = diff.mode.next();
                self.status_message = format!("Diff mode: {}", diff.mode.label());
                self.spawn_diff_task()
            }
            Message::ToggleDiffSyncScroll => {
                if let Some(diff) = &mut self.diff {
                    diff.sync_scroll = !diff.sync_scroll;
                    self.status_message = format!(
                        "Sync-scroll {}",
                        if diff.sync_scroll { "ON" } else { "OFF" }
                    );
                }
                Task::none()
            }
            Message::DiffNextHunk => self.jump_diff_hunk(true),
            Message::DiffPrevHunk => self.jump_diff_hunk(false),
            Message::DiffProgressUpdate {
                generation,
                scanned,
                total,
                hunks,
            } => {
                // Diffs rerun after every edit, also while a save or another operation runs,
                // whose progress stays.
                if self.diff.as_ref().is_some_and(|d| d.diff_gen == generation)
                    && !self.save_in_progress()
                    && self.active_cancel.is_none()
                {
                    self.active_progress = Some(OpProgress {
                        label: format!("Diffing ({hunks} hunks)"),
                        current: scanned,
                        total,
                    });
                }
                Task::none()
            }
            Message::DiffCompleted { generation, result } => {
                let Some(diff) = &mut self.diff else {
                    return Task::none();
                };
                if diff.diff_gen != generation {
                    return Task::none();
                }
                diff.diff_cancel = None;
                if self
                    .active_progress
                    .as_ref()
                    .is_some_and(|p| p.label.starts_with("Diffing"))
                {
                    self.active_progress = None;
                }
                match result {
                    Ok(res) => {
                        let mut left_spans = Vec::with_capacity(res.hunks.len());
                        let mut right_spans = Vec::with_capacity(res.hunks.len());
                        for h in &res.hunks {
                            left_spans.push(DiffSpan {
                                start: h.left_offset,
                                end: h.left_offset.saturating_add(h.left_len),
                                kind: h.kind,
                            });
                            right_spans.push(DiffSpan {
                                start: h.right_offset,
                                end: h.right_offset.saturating_add(h.right_len),
                                kind: h.kind,
                            });
                        }
                        let msg = if res.is_identical() {
                            format!("Diff ({}): files are identical", res.mode_used.label())
                        } else {
                            let trunc = if res.truncated { "+" } else { "" };
                            format!(
                                "Diff ({}): {}{} hunk(s), {} differing B",
                                res.mode_used.label(),
                                res.hunks.len(),
                                trunc,
                                res.differing_bytes
                            )
                        };
                        diff.left_diff_spans = left_spans;
                        diff.right_diff_spans = right_spans;
                        diff.active_hunk = None;
                        diff.result = Some(res);
                        self.status_message = msg;
                        self.refresh_grid();
                        self.refresh_right_grid();
                    }
                    Err(e) => {
                        self.status_message = format!("Diff failed: {e}");
                    }
                }
                Task::none()
            }
            Message::DiffRightPressed(pos) => {
                self.open_menu = None;
                self.context_menu = None;
                self.results_filter_focused = false;
                if let Some(diff) = &mut self.diff {
                    diff.right_hovered_point = None;
                    diff.right_hovered_offset = None;
                    if let Some((off, _)) = diff.right_renderer.hit_test(
                        pos.x,
                        pos.y,
                        &self.grid_config,
                        diff.right_top_row,
                        diff.right_doc.len(),
                    ) {
                        diff.right_cursor = off;
                        diff.right_selection_anchor = Some(off);
                        diff.right_selection = None;
                        self.refresh_right_grid();
                    }
                }
                Task::none()
            }
            Message::DiffRightRightPressed { local, window } => {
                self.open_menu = None;
                self.results_filter_focused = false;
                if let Some(diff) = &mut self.diff {
                    if let Some((off, _)) = diff.right_renderer.hit_test(
                        local.x,
                        local.y,
                        &self.grid_config,
                        diff.right_top_row,
                        diff.right_doc.len(),
                    ) {
                        let inside_sel = diff
                            .right_selection
                            .map(|(a, b)| off >= a.min(b) && off <= a.max(b))
                            .unwrap_or(false);
                        if !inside_sel {
                            diff.right_cursor = off;
                            diff.right_selection = None;
                            diff.right_selection_anchor = None;
                        }
                        self.context_menu = Some(ContextMenuState {
                            position: window,
                            target: ContextMenuTarget::DiffRight { offset: off },
                        });
                        self.refresh_right_grid();
                    } else {
                        self.context_menu = None;
                    }
                }
                Task::none()
            }
            Message::DiffRightDragged(pos) => {
                if let Some(diff) = &mut self.diff {
                    diff.right_hovered_point = None;
                    diff.right_hovered_offset = None;
                    if let Some((off, _)) = diff.right_renderer.hit_test(
                        pos.x,
                        pos.y,
                        &self.grid_config,
                        diff.right_top_row,
                        diff.right_doc.len(),
                    ) {
                        let anchor = diff.right_selection_anchor.unwrap_or(diff.right_cursor);
                        diff.right_cursor = off;
                        diff.right_selection = Some((anchor.min(off), anchor.max(off)));
                        self.refresh_right_grid();
                    }
                }
                Task::none()
            }
            Message::DiffRightScrolled(dy) => {
                self.context_menu = None;
                let delta_rows = if dy > 0.0 {
                    -(dy.ceil() as i64)
                } else {
                    (-dy).ceil() as i64
                };
                if let Some(diff) = &mut self.diff {
                    let right_max =
                        total_rows_for(diff.right_doc.len(), self.grid_config.bytes_per_row)
                            .saturating_sub(self.grid_config.visible_rows as u64);
                    diff.right_top_row =
                        scroll_row_value(diff.right_top_row, delta_rows, right_max);
                    let sync = diff.sync_scroll;
                    if sync {
                        self.scroll_by_rows(delta_rows);
                        self.refresh_grid();
                    }
                    self.refresh_hover();
                    self.refresh_right_grid();
                }
                Task::none()
            }
            Message::DiffRightHovered(maybe_pos) => {
                if let Some(diff) = &mut self.diff {
                    diff.right_hovered_point = maybe_pos;
                    diff.right_hovered_offset = maybe_pos.and_then(|pos| {
                        diff.right_renderer
                            .hit_test(
                                pos.x,
                                pos.y,
                                &self.grid_config,
                                diff.right_top_row,
                                diff.right_doc.len(),
                            )
                            .map(|(off, _)| off)
                    });
                }
                Task::none()
            }
            Message::RequestExportPatch(format) => pick_export_patch_task(format),
            Message::ExportPatchPicked(format, Some(path)) => self.start_patch_export(format, path),
            Message::ExportPatchPicked(_, None) => Task::none(),
            Message::PatchExportCompleted {
                generation,
                path,
                format,
                bytes_len,
                result,
            } => {
                if generation != self.op_gen {
                    return Task::none();
                }
                self.active_cancel = None;
                if self
                    .active_progress
                    .as_ref()
                    .is_some_and(|p| p.label == "Exporting Patch")
                {
                    self.active_progress = None;
                }
                match result {
                    Ok(()) => {
                        self.status_message = format!(
                            "Exported {} patch ({} B) to {}",
                            format.display_name(),
                            bytes_len,
                            path.display()
                        );
                    }
                    Err(err) => {
                        self.status_message = err;
                    }
                }
                Task::none()
            }
            Message::RequestImportPatch => {
                if self.doc.read_only() {
                    self.status_message = "Read-only mode: cannot apply patch".to_owned();
                    return Task::none();
                }
                pick_import_patch_task()
            }
            Message::ImportPatchPicked(Some(path)) => self.apply_patch_file(&path),
            Message::ImportPatchPicked(None) => Task::none(),
            Message::OpenRecentFile(path) => {
                self.active_bar = ActiveBar::None;
                self.recompute_grid_layout();
                self.request_open_path(path)
            }
            Message::ReloadSchemas => self.reload_schemas(),
            Message::ReplaceInputChanged(val) => {
                self.replace_input = val;
                Task::none()
            }
            Message::ReplaceCurrent => self.perform_replace_current(),
            Message::StartReplaceAll => self.start_replace_all(),
            Message::ReplaceAllMatchesFound {
                generation,
                revision,
                replacement,
                matches,
            } => {
                if generation != self.op_gen {
                    return Task::none();
                }
                self.active_cancel = None;
                self.active_progress = None;
                match matches {
                    Ok(matches) => {
                        if !self.doc_epoch_is_current(revision) {
                            self.status_message =
                                "Document changed during search; Replace All aborted".to_owned();
                            return Task::none();
                        }
                        let Some(first) = matches.runs().first().map(|run| run.start) else {
                            self.status_message = "No matches to replace".to_owned();
                            return Task::none();
                        };
                        match self.doc.replace_occurrences(&matches, &replacement) {
                            Ok(count) => {
                                self.selection = None;
                                self.selection_anchor = None;
                                self.nibble_low = false;
                                self.cursor = first.min(self.doc.len().saturating_sub(1));
                                self.top_row = self.top_row.min(self.max_top_row());
                                self.ensure_cursor_visible();
                                self.refresh_grid();
                                self.status_message =
                                    format!("Replaced {count} occurrence(s) (1 undo step)");
                                self.after_doc_edit_tasks()
                            }
                            Err(e) => {
                                self.status_message = format!("Replace All failed: {e}");
                                Task::none()
                            }
                        }
                    }
                    Err(e) => {
                        self.status_message = e;
                        Task::none()
                    }
                }
            }
            Message::BeginInspectorEdit(field, initial) => {
                if self.doc.read_only() {
                    self.status_message = "Read-only mode: inspector editing disabled".to_owned();
                    return Task::none();
                }
                self.node_edit = None;
                self.inspector_edit = Some((field, initial));
                focus(Id::new(INSPECTOR_INPUT_ID))
            }
            Message::InspectorInputChanged(val) => {
                if let Some((_, cur)) = &mut self.inspector_edit {
                    *cur = val;
                }
                Task::none()
            }
            Message::CommitInspectorEdit => {
                let Some((field, raw)) = self.inspector_edit.clone() else {
                    return Task::none();
                };
                if self.doc.read_only() {
                    self.inspector_edit = None;
                    self.status_message = "Read-only mode: inspector editing disabled".to_owned();
                    return Task::none();
                }
                match DataInspector::encode(field, &raw, self.endianness) {
                    Ok(bytes) => {
                        if let Err(err) = self.doc.overwrite(self.cursor, &bytes) {
                            self.status_message = format!("Inspector write failed: {err}");
                            return Task::none();
                        }
                        self.inspector_edit = None;
                        self.selection = None;
                        self.selection_anchor = None;
                        self.nibble_low = false;
                        self.refresh_grid();
                        self.status_message = format!(
                            "Updated {} ({} B at 0x{:X})",
                            field.label(),
                            bytes.len(),
                            self.cursor
                        );
                        self.after_doc_edit_tasks()
                    }
                    Err(err) => {
                        self.status_message = err.to_string();
                        Task::none()
                    }
                }
            }
            Message::CancelInspectorEdit => {
                self.inspector_edit = None;
                Task::none()
            }
            Message::ToggleInspectorBit(bit) => self.toggle_inspector_bit(bit),
            Message::SelectionStatsComputed {
                generation,
                revision,
                start,
                len,
                stats,
            } => {
                if generation != self.stats_gen || !self.doc_epoch_is_current(revision) {
                    return Task::none();
                }
                self.histogram_hover = None;
                match stats {
                    Ok(s) => {
                        self.selection_stats = Some((revision, start, len, s));
                        self.stats_notice = None;
                    }
                    Err(e) => {
                        self.stats_notice = Some(format!("Stats failed: {e}"));
                    }
                }
                Task::none()
            }
            Message::CopyDigest(kind) => self.copy_digest(kind),
            Message::SetTypedSearchKind(kind) => {
                self.search_mode = SearchMode::Number(kind);
                Task::none()
            }
            Message::StartFindAll => self.start_find_all(),
            Message::FindAllCompleted {
                generation,
                revision,
                results,
            } => {
                if generation != self.op_gen {
                    return Task::none();
                }
                self.active_cancel = None;
                self.active_progress = None;
                if !self.doc_epoch_is_current(revision) {
                    self.status_message =
                        "Document changed during search; Find All discarded".to_owned();
                    return Task::none();
                }
                match results {
                    Ok(matches) => {
                        let count = matches.len();
                        let truncated = count >= MAX_FIND_ALL_RESULTS;
                        self.find_results = Some(matches);
                        self.results_tab = ResultsTab::Matches;
                        self.results_open = true;
                        self.recompute_grid_layout();
                        self.status_message = if truncated {
                            format!("Found {count}+ match(es) (capped at {MAX_FIND_ALL_RESULTS})")
                        } else {
                            format!("Found {count} match(es)")
                        };
                    }
                    Err(e) => {
                        self.status_message = e;
                    }
                }
                Task::none()
            }
            Message::StringsMinLenChanged(val) => {
                self.strings_min_len = val;
                Task::none()
            }
            Message::ToggleStringsEncoding(enc) => {
                match enc {
                    StringEncoding::Ascii => self.strings_ascii = !self.strings_ascii,
                    StringEncoding::Utf16Le => self.strings_utf16_le = !self.strings_utf16_le,
                    StringEncoding::Utf16Be => self.strings_utf16_be = !self.strings_utf16_be,
                }
                Task::none()
            }
            Message::StartExtractStrings => self.start_extract_strings(),
            Message::StringsExtracted {
                generation,
                revision,
                result,
            } => {
                if generation != self.op_gen {
                    return Task::none();
                }
                self.active_cancel = None;
                self.active_progress = None;
                if !self.doc_epoch_is_current(revision) {
                    self.status_message =
                        "Document changed during scan; strings extraction discarded".to_owned();
                    return Task::none();
                }
                match result {
                    Ok((items, truncated)) => {
                        let count = items.len();
                        self.extracted_strings = Some((items, truncated));
                        self.results_tab = ResultsTab::Strings;
                        self.results_open = true;
                        self.recompute_grid_layout();
                        self.status_message = if truncated {
                            format!("Extracted {count}+ string(s) (truncated)")
                        } else {
                            format!("Extracted {count} string(s)")
                        };
                    }
                    Err(e) => {
                        self.status_message = e;
                    }
                }
                Task::none()
            }
            Message::SetResultsTab(tab) => {
                self.results_tab = tab;
                if tab != ResultsTab::Strings {
                    self.results_filter_focused = false;
                }
                Task::none()
            }
            Message::ResultsFilterChanged(val) => {
                self.results_filter = val;
                self.results_filter_focused = true;
                Task::none()
            }
            Message::CloseResultsDrawer => {
                self.results_open = false;
                self.results_filter_focused = false;
                self.recompute_grid_layout();
                Task::none()
            }
            Message::JumpResult { offset, len } => {
                if self.doc.is_empty() {
                    return Task::none();
                }
                let clamped = offset.min(self.doc.len() - 1);
                let sel = if len > 0 {
                    let end = clamped
                        .saturating_add(len as u64 - 1)
                        .min(self.doc.len() - 1);
                    Some((clamped, end))
                } else {
                    None
                };
                self.jump_and_refresh_stats(clamped, sel)
            }
            Message::SetFillMode(mode) => {
                self.fill_mode = mode;
                Task::none()
            }
            Message::ToggleFillPatternKind => {
                self.fill_pattern_kind = match self.fill_pattern_kind {
                    FillPatternKind::Hex => FillPatternKind::Incrementing,
                    FillPatternKind::Incrementing => FillPatternKind::Hex,
                };
                Task::none()
            }
            Message::FillPatternInputChanged(val) => {
                self.fill_pattern_input = val;
                Task::none()
            }
            Message::FillCountInputChanged(val) => {
                self.fill_count_input = val;
                Task::none()
            }
            Message::ApplyFillOrInsert => self.apply_fill_or_insert(),
            Message::SetTransformChoice(choice) => {
                self.transform_choice = choice;
                Task::none()
            }
            Message::TransformParamChanged(val) => {
                self.transform_param_input = val;
                Task::none()
            }
            Message::ApplyTransform => self.apply_transform(),
            Message::SelectCrcPreset(preset) => {
                self.crc_preset = preset;
                let p = preset.params();
                self.crc_width = p.width.to_string();
                self.crc_poly = format!("0x{:X}", p.poly);
                self.crc_init = format!("0x{:X}", p.init);
                self.crc_xorout = format!("0x{:X}", p.xorout);
                self.crc_refin = p.refin;
                self.crc_refout = p.refout;
                self.crc_result = None;
                Task::none()
            }
            Message::CrcWidthChanged(v) => {
                self.crc_width = v;
                self.crc_result = None;
                Task::none()
            }
            Message::CrcPolyChanged(v) => {
                self.crc_poly = v;
                self.crc_result = None;
                Task::none()
            }
            Message::CrcInitChanged(v) => {
                self.crc_init = v;
                self.crc_result = None;
                Task::none()
            }
            Message::CrcXorOutChanged(v) => {
                self.crc_xorout = v;
                self.crc_result = None;
                Task::none()
            }
            Message::ToggleCrcRefIn => {
                self.crc_refin = !self.crc_refin;
                self.crc_result = None;
                Task::none()
            }
            Message::ToggleCrcRefOut => {
                self.crc_refout = !self.crc_refout;
                self.crc_result = None;
                Task::none()
            }
            Message::ComputeCustomCrc => self.start_custom_crc(),
            Message::CustomCrcComputed {
                generation,
                revision,
                width,
                result,
            } => {
                if generation != self.op_gen {
                    return Task::none();
                }
                self.active_cancel = None;
                self.active_progress = None;
                if !self.doc_epoch_is_current(revision) {
                    self.status_message =
                        "Document changed during the calculation; CRC discarded".to_owned();
                    return Task::none();
                }
                match result {
                    Ok(val) => {
                        let w = width.clamp(1, 64);
                        let hex_digits = usize::from(w).div_ceil(4);
                        let formatted = format!("0x{val:0hex_digits$X}");
                        self.crc_result = Some(formatted.clone());
                        self.status_message = format!("Custom CRC-{w}: {formatted}");
                    }
                    Err(e) => {
                        self.crc_result = None;
                        self.status_message = e;
                    }
                }
                Task::none()
            }
            Message::ReloadExternalFile => {
                if self.refuse_while_saving_or_replacing("reloading") {
                    return Task::none();
                }
                let Some(path) = self.doc.path().map(|p| p.to_path_buf()) else {
                    self.external_change_detected = false;
                    self.recompute_grid_layout();
                    return Task::none();
                };
                let ro = self.doc.read_only();
                let saved_cursor = self.cursor;
                match self.open_doc_with_budget(&path, ro) {
                    Ok(doc) => {
                        self.cancel_non_save_ops();
                        if self.diff.as_ref().is_some_and(|d| d.is_unsaved_diff) {
                            self.close_diff_session();
                        }
                        self.doc = doc;
                        self.cursor = saved_cursor.min(self.doc.len().saturating_sub(1));
                        self.selection = None;
                        self.selection_anchor = None;
                        self.nibble_low = false;
                        self.top_row = self.top_row.min(self.max_top_row());
                        self.external_change_detected = false;
                        self.watch_delta = None;
                        self.watch_prev_doc = None;
                        self.inspector_edit = None;
                        self.node_edit = None;
                        self.crc_result = None;
                        self.find_results = None;
                        self.extracted_strings = None;
                        self.results_filter.clear();
                        self.results_open = false;
                        self.results_filter_focused = false;
                        self.recompute_grid_layout();
                        self.refresh_grid();
                        self.status_message =
                            format!("Reloaded {} ({} B)", path.display(), self.doc.len());
                        self.after_doc_edit_tasks()
                    }
                    Err(e) => {
                        self.status_message = format!("Reload failed: {e}");
                        Task::none()
                    }
                }
            }
            Message::KeepExternalFile => {
                // Keeping the buffer is only consistent when the open file is intact (the path
                // was replaced or removed). After an in-place rewrite, keep the edits on top of
                // the new contents, which requires the length to be unchanged.
                if self.probe_external_change()
                    && matches!(
                        self.external_change,
                        ExternalChange::FileModified { .. } | ExternalChange::Appended
                    )
                {
                    return match self.doc.rebase_onto_modified_file() {
                        Ok(()) => {
                            self.external_change = ExternalChange::None;
                            self.external_change_detected = false;
                            self.recompute_grid_layout();
                            self.refresh_grid();
                            self.status_message =
                                "Kept edits; unedited bytes now come from the modified file"
                                    .to_owned();
                            self.after_doc_edit_tasks()
                        }
                        Err(e) => {
                            let next = if self.external_change == ExternalChange::Appended {
                                "Save As keeps them in another file"
                            } else {
                                "reload the file to continue"
                            };
                            self.status_message = format!("Cannot keep edits ({e}); {next}");
                            Task::none()
                        }
                    };
                }
                self.doc.acknowledge_external_modification();
                self.external_change_detected = false;
                self.recompute_grid_layout();
                self.status_message = "Kept current buffer (acknowledged disk change)".to_owned();
                Task::none()
            }
            Message::BookmarkInputChanged(val) => {
                self.bookmark_input = val;
                Task::none()
            }
            Message::AddBookmark => {
                let doc_len = self.doc.len();
                if doc_len == 0 {
                    self.status_message = "Cannot add bookmark to an empty document".to_owned();
                    return Task::none();
                }
                let max_off = doc_len - 1;
                let (bm_off, bm_len) = match self.selection {
                    Some((a, b)) => {
                        let s = a.min(b).min(max_off);
                        let e = a.max(b).min(max_off);
                        (s, (e - s).saturating_add(1))
                    }
                    None => (self.cursor.min(max_off), 1),
                };
                let label = if self.bookmark_input.trim().is_empty() {
                    format!("0x{bm_off:X}")
                } else {
                    self.bookmark_input.trim().to_owned()
                };
                let bm_color = self.bookmark_color;
                if let Some(existing) = self.bookmarks.iter_mut().find(|b| b.offset == bm_off) {
                    existing.label = label.clone();
                    existing.length = bm_len;
                    existing.color = bm_color;
                } else {
                    self.bookmarks.push(Bookmark {
                        offset: bm_off,
                        length: bm_len,
                        label: label.clone(),
                        color: bm_color,
                    });
                    self.bookmarks.sort_by_key(|b| b.offset);
                }
                self.persist_active_bookmarks();
                self.active_bar = ActiveBar::None;
                self.bookmark_input.clear();
                self.recompute_grid_layout();
                self.refresh_grid();
                let shown = truncate_chars(&label, MAX_STATUS_LABEL_CHARS);
                self.status_message = if bm_len > 1 {
                    format!("Bookmarked 0x{bm_off:X} ({bm_len} B): {shown}")
                } else {
                    format!("Bookmarked 0x{bm_off:X}: {shown}")
                };
                Task::none()
            }
            Message::JumpBookmark(offset) => {
                let sel = self
                    .bookmarks
                    .iter()
                    .find(|b| b.offset == offset)
                    .filter(|b| b.length > 1 && !self.doc.is_empty())
                    .map(|b| {
                        let max_off = self.doc.len() - 1;
                        let s = b.offset.min(max_off);
                        let e = b.offset.saturating_add(b.length - 1).min(max_off);
                        (s, e)
                    });
                let stats_task = self.jump_and_refresh_stats(offset, sel);
                self.status_message = format!("Jumped to bookmark 0x{offset:X}");
                stats_task
            }
            Message::RemoveBookmark(offset) => {
                self.bookmarks.retain(|b| b.offset != offset);
                self.persist_active_bookmarks();
                self.refresh_grid();
                Task::none()
            }
            Message::ToggleMenu(menu) => {
                self.context_menu = None;
                self.command_palette_open = false;
                self.open_menu = if self.open_menu == Some(menu) {
                    None
                } else {
                    Some(menu)
                };
                Task::none()
            }
            Message::CloseMenu => {
                self.open_menu = None;
                self.context_menu = None;
                Task::none()
            }
            Message::MenuInvoke(inner) => {
                self.open_menu = None;
                self.context_menu = None;
                self.update(*inner)
            }
            Message::SetTheme(mode) => {
                self.theme_mode = mode;
                self.config.theme = mode;
                self.save_config();
                self.refresh_grid();
                self.refresh_right_grid();
                self.status_message = format!("Theme: {}", mode.label());
                Task::none()
            }
            Message::SetOffsetBase(decimal) => {
                if self.grid_config.decimal_offsets != decimal {
                    self.grid_config.decimal_offsets = decimal;
                    self.config.decimal_offsets = decimal;
                    self.save_config();
                    self.refresh_grid();
                    self.refresh_right_grid();
                }
                Task::none()
            }
            Message::SetEditMode(edit_mode) => {
                self.edit_mode = edit_mode;
                self.nibble_low = false;
                self.refresh_grid();
                Task::none()
            }
            Message::SelectParser(choice) => match choice {
                ParserChoice::Auto => self.update(Message::ClearExplicitSchema),
                ParserChoice::Builtin(fmt) => self.update(Message::SetFormatOverride(Some(fmt))),
                ParserChoice::Schema { id, .. } => self.update(Message::ApplyInstalledSchema(id)),
            },
            Message::SetByteGroup(group) => {
                let sanitized = match group {
                    1 | 2 | 4 | 8 => group,
                    _ => 1,
                };
                self.grid_config.byte_group = sanitized;
                self.config.byte_group = sanitized;
                self.save_config();
                self.refresh_hover();
                self.refresh_grid();
                self.refresh_right_grid();
                self.status_message = format!("Byte grouping: {sanitized} B");
                Task::none()
            }
            Message::BaseAddressInputChanged(val) => {
                self.base_address_input = val;
                Task::none()
            }
            Message::ApplyBaseAddress => {
                match parse_u64_arg(&self.base_address_input) {
                    Ok(va) => {
                        self.base_address = va;
                        self.grid_config.base_address = va;
                        self.active_bar = ActiveBar::None;
                        self.recompute_grid_layout();
                        self.refresh_grid();
                        self.refresh_right_grid();
                        self.status_message = format!("Virtual base address set to 0x{va:X}");
                    }
                    Err(e) => {
                        self.status_message =
                            format!("Base address error: {}", status_error_text(&e));
                    }
                }
                Task::none()
            }
            Message::ResetBaseAddress => {
                self.base_address = 0;
                self.grid_config.base_address = 0;
                self.base_address_input = "0x0".to_owned();
                self.active_bar = ActiveBar::None;
                self.recompute_grid_layout();
                self.refresh_grid();
                self.refresh_right_grid();
                self.status_message = "Reset virtual base address to 0x0".to_owned();
                Task::none()
            }
            Message::MinimapComputed {
                generation,
                revision,
                buckets,
            } => {
                if generation != self.minimap_gen || !self.doc_epoch_is_current(revision) {
                    return Task::none();
                }
                self.minimap_cancel = None;
                self.minimap_pending = false;
                if let Ok(profile) = buckets {
                    self.minimap_buckets = profile;
                }
                Task::none()
            }
            Message::RequestSaveSelection => {
                let Some((a, b)) = self.selection else {
                    self.status_message = "Select a byte range first".to_owned();
                    return Task::none();
                };
                let (s, e) = if a <= b { (a, b) } else { (b, a) };
                let suggested = format!("slice_0x{s:X}_0x{e:X}.bin");
                Task::perform(
                    async move {
                        rfd::AsyncFileDialog::new()
                            .set_file_name(&suggested)
                            .save_file()
                            .await
                            .map(|f| f.path().to_path_buf())
                    },
                    Message::SaveSelectionPicked,
                )
            }
            Message::SaveSelectionPicked(Some(path)) => {
                let Some((a, b)) = self.selection else {
                    self.status_message = "No active selection to save".to_owned();
                    return Task::none();
                };
                let (start, end_inclusive) = if a <= b { (a, b) } else { (b, a) };
                let total = end_inclusive.saturating_sub(start).saturating_add(1);
                if self.refuse_while_saving_or_replacing("saving the selection") {
                    return Task::none();
                }
                if let Some(flag) = self.active_cancel.take() {
                    flag.store(true, Ordering::Relaxed);
                }
                self.op_gen = self.op_gen.saturating_add(1);
                let generation = self.op_gen;
                let cancel = Arc::new(AtomicBool::new(false));
                self.active_cancel = Some(cancel.clone());
                let snap = self.doc.snapshot();
                self.active_progress = Some(OpProgress {
                    label: "Saving selection".to_owned(),
                    current: 0,
                    total,
                });
                self.status_message = format!("Saving selection to {}...", path.display());
                Task::stream(stream::channel(32, async move |mut sender| {
                    let (done_tx, done_rx) = oneshot::channel();
                    let mut progress_tx = sender.clone();
                    let dest = path.clone();

                    std::thread::spawn(move || {
                        let mut last_sent = Instant::now() - Duration::from_secs(1);
                        let result = snap
                            .write_range_atomic_to_path(start, end_inclusive, &dest, &cancel, |p| {
                                if last_sent.elapsed() >= Duration::from_millis(40) {
                                    last_sent = Instant::now();
                                    let _ = progress_tx.try_send(Message::SaveProgress {
                                        generation,
                                        written: p.bytes_written,
                                        total: p.total_bytes,
                                    });
                                }
                            })
                            .map_err(|e| e.to_string());
                        let _ = done_tx.send(Message::SaveSelectionCompleted {
                            generation,
                            path: dest,
                            result,
                        });
                    });

                    if let Ok(done_msg) = done_rx.await {
                        let _ = sender.send(done_msg).await;
                    }
                }))
            }
            Message::SaveSelectionPicked(None) => Task::none(),
            Message::SaveSelectionCompleted {
                generation,
                path,
                result,
            } => {
                if generation != self.op_gen {
                    return Task::none();
                }
                self.active_cancel = None;
                self.active_progress = None;
                match result {
                    Ok(bytes) => {
                        self.status_message =
                            format!("Saved {bytes} B selection to {}", path.display());
                    }
                    Err(err) => {
                        self.status_message = format!("Save selection failed: {err}");
                    }
                }
                Task::none()
            }
            Message::RequestInsertFile => {
                if self.doc.read_only() {
                    self.status_message = "Read-only mode: file insert disabled".to_owned();
                    return Task::none();
                }
                Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .pick_file()
                            .await
                            .map(|f| f.path().to_path_buf())
                    },
                    Message::InsertFilePicked,
                )
            }
            Message::InsertFilePicked(Some(path)) => {
                if self.doc.read_only() {
                    self.status_message = "Read-only mode: file insert disabled".to_owned();
                    return Task::none();
                }
                let at = self.cursor.min(self.doc.len());
                match self.doc.insert_file(at, &path) {
                    Ok(inserted) => {
                        self.node_edit = None;
                        self.inspector_edit = None;
                        self.nibble_low = false;
                        if inserted > 0 {
                            let end = at.saturating_add(inserted - 1);
                            self.selection = Some((at, end));
                            self.selection_anchor = Some(at);
                        } else {
                            self.selection = None;
                            self.selection_anchor = None;
                        }
                        self.ensure_cursor_visible();
                        self.refresh_grid();
                        self.status_message =
                            format!("Inserted {inserted} B from {} at 0x{at:X}", path.display());
                        self.after_doc_edit_tasks()
                    }
                    Err(err) => {
                        self.status_message = format!("Insert file failed: {err}");
                        Task::none()
                    }
                }
            }
            Message::InsertFilePicked(None) => Task::none(),
            Message::SplitChunkSizeChanged(val) => {
                self.split_chunk_input = val;
                Task::none()
            }
            Message::RequestSplitFile => {
                match parse_u64_arg(&self.split_chunk_input) {
                    Ok(sz) if sz > 0 => {}
                    Ok(_) => {
                        self.status_message = "Chunk size must be > 0".to_owned();
                        return Task::none();
                    }
                    Err(err) => {
                        self.status_message =
                            format!("Chunk size error: {}", status_error_text(&err));
                        return Task::none();
                    }
                }
                Task::perform(
                    async {
                        rfd::AsyncFileDialog::new()
                            .pick_folder()
                            .await
                            .map(|f| f.path().to_path_buf())
                    },
                    Message::SplitOutDirPicked,
                )
            }
            Message::SplitOutDirPicked(Some(out_dir)) => {
                let chunk_size = match parse_u64_arg(&self.split_chunk_input) {
                    Ok(sz) if sz > 0 => sz,
                    Ok(_) => {
                        self.status_message = "Chunk size must be > 0".to_owned();
                        return Task::none();
                    }
                    Err(err) => {
                        self.status_message =
                            format!("Chunk size error: {}", status_error_text(&err));
                        return Task::none();
                    }
                };
                if self.refuse_while_saving_or_replacing("splitting the file") {
                    return Task::none();
                }
                if let Some(flag) = self.active_cancel.take() {
                    flag.store(true, Ordering::Relaxed);
                }
                self.op_gen = self.op_gen.saturating_add(1);
                let generation = self.op_gen;
                let cancel = Arc::new(AtomicBool::new(false));
                self.active_cancel = Some(cancel.clone());
                let snap = self.doc.snapshot();
                let total = snap.len();
                let prefix = self
                    .doc
                    .path()
                    .and_then(|p| p.file_name())
                    .and_then(|n| n.to_str())
                    .unwrap_or("buffer")
                    .to_owned();
                self.active_progress = Some(OpProgress {
                    label: "Splitting".to_owned(),
                    current: 0,
                    total,
                });
                self.status_message = format!("Splitting into {}...", out_dir.display());
                Task::stream(stream::channel(32, async move |mut sender| {
                    let (done_tx, done_rx) = oneshot::channel();
                    let mut progress_tx = sender.clone();

                    std::thread::spawn(move || {
                        let mut last_sent = Instant::now() - Duration::from_secs(1);
                        let result = split_file_chunks(
                            &snap,
                            &out_dir,
                            &prefix,
                            chunk_size,
                            4096,
                            &cancel,
                            |p| {
                                if last_sent.elapsed() >= Duration::from_millis(40) {
                                    last_sent = Instant::now();
                                    let _ = progress_tx.try_send(Message::SaveProgress {
                                        generation,
                                        written: p.bytes_written,
                                        total: p.total_bytes,
                                    });
                                }
                            },
                        )
                        .map_err(|e| e.to_string());
                        let _ = done_tx.send(Message::SplitCompleted { generation, result });
                    });

                    if let Ok(done_msg) = done_rx.await {
                        let _ = sender.send(done_msg).await;
                    }
                }))
            }
            Message::SplitOutDirPicked(None) => Task::none(),
            Message::SplitCompleted { generation, result } => {
                if generation != self.op_gen {
                    return Task::none();
                }
                self.active_cancel = None;
                self.active_progress = None;
                match result {
                    Ok(parts) => {
                        self.active_bar = ActiveBar::None;
                        self.recompute_grid_layout();
                        self.status_message = format!("Split file into {} chunk(s)", parts.len());
                    }
                    Err(err) => {
                        self.status_message = format!("Split failed: {err}");
                    }
                }
                Task::none()
            }
            Message::RequestConcatFiles => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .pick_files()
                        .await
                        .map(|list| list.into_iter().map(|f| f.path().to_path_buf()).collect())
                },
                Message::ConcatInputsPicked,
            ),
            Message::ConcatInputsPicked(Some(inputs)) => {
                if inputs.is_empty() {
                    self.status_message = "Select at least one input file".to_owned();
                    return Task::none();
                }
                Task::perform(
                    async move {
                        let dest = rfd::AsyncFileDialog::new()
                            .set_file_name("concatenated.bin")
                            .save_file()
                            .await
                            .map(|f| f.path().to_path_buf());
                        (inputs, dest)
                    },
                    |(inputs, dest)| Message::ConcatDestPicked(inputs, dest),
                )
            }
            Message::ConcatInputsPicked(None) => Task::none(),
            Message::ConcatDestPicked(inputs, Some(dest)) => {
                if self.refuse_while_saving_or_replacing("concatenating files") {
                    return Task::none();
                }
                if let Some(flag) = self.active_cancel.take() {
                    flag.store(true, Ordering::Relaxed);
                }
                self.op_gen = self.op_gen.saturating_add(1);
                let generation = self.op_gen;
                let cancel = Arc::new(AtomicBool::new(false));
                self.active_cancel = Some(cancel.clone());
                let total_est: u64 = inputs
                    .iter()
                    .filter_map(|p| std::fs::metadata(p).ok().map(|m| m.len()))
                    .fold(0u64, u64::saturating_add);
                self.active_progress = Some(OpProgress {
                    label: "Concatenating".to_owned(),
                    current: 0,
                    total: total_est,
                });
                self.status_message = format!("Concatenating {} file(s)...", inputs.len());
                Task::stream(stream::channel(32, async move |mut sender| {
                    let (done_tx, done_rx) = oneshot::channel();
                    let mut progress_tx = sender.clone();
                    let dest_task = dest.clone();

                    std::thread::spawn(move || {
                        let mut last_sent = Instant::now() - Duration::from_secs(1);
                        let result = concatenate_files(&inputs, &dest_task, &cancel, |p| {
                            if last_sent.elapsed() >= Duration::from_millis(40) {
                                last_sent = Instant::now();
                                let _ = progress_tx.try_send(Message::SaveProgress {
                                    generation,
                                    written: p.bytes_written,
                                    total: p.total_bytes,
                                });
                            }
                        })
                        .map_err(|e| e.to_string());
                        let _ = done_tx.send(Message::ConcatCompleted {
                            generation,
                            path: dest_task,
                            result,
                        });
                    });

                    if let Ok(done_msg) = done_rx.await {
                        let _ = sender.send(done_msg).await;
                    }
                }))
            }
            Message::ConcatDestPicked(_, None) => Task::none(),
            Message::ConcatCompleted {
                generation,
                path,
                result,
            } => {
                if generation != self.op_gen {
                    return Task::none();
                }
                self.active_cancel = None;
                self.active_progress = None;
                match result {
                    Ok(total) => {
                        self.active_bar = ActiveBar::None;
                        self.recompute_grid_layout();
                        self.status_message =
                            format!("Concatenated {total} B into {}", path.display());
                    }
                    Err(err) => {
                        self.status_message = format!("Concatenate failed: {err}");
                    }
                }
                Task::none()
            }
            Message::BeginNodeEdit {
                node_id,
                offset,
                len,
                hint,
            } => {
                if self.doc.read_only() {
                    self.status_message = "Read-only mode: tree editing disabled".to_owned();
                    return Task::none();
                }
                let sel = if len > 0 && offset < self.doc.len() {
                    let end = offset
                        .saturating_add(len - 1)
                        .min(self.doc.len().saturating_sub(1));
                    Some((offset, end))
                } else {
                    None
                };
                self.jump_to(offset, sel);
                let seed = hint.seed.clone();
                self.node_edit = Some(ActiveNodeEdit {
                    node_id,
                    offset,
                    len,
                    hint,
                    input: seed,
                });
                Task::batch([
                    self.refresh_selection_stats(),
                    focus(Id::new(NODE_EDIT_INPUT_ID)),
                ])
            }
            Message::NodeEditInputChanged(val) => {
                if let Some(edit) = &mut self.node_edit {
                    edit.input = val;
                }
                Task::none()
            }
            Message::CancelNodeEdit => {
                self.node_edit = None;
                Task::none()
            }
            Message::CommitNodeEdit => {
                let Some(edit) = self.node_edit.clone() else {
                    return Task::none();
                };
                if self.doc.read_only() {
                    self.node_edit = None;
                    self.status_message = "Read-only mode: tree editing disabled".to_owned();
                    return Task::none();
                }
                let encoded = if edit.hint.field == InspectorField::Utf8 && edit.input.is_empty() {
                    Ok(vec![0u8; edit.len as usize])
                } else {
                    DataInspector::encode(edit.hint.field, &edit.input, edit.hint.endian)
                };
                match encoded {
                    Ok(mut bytes) => {
                        if edit.hint.field == InspectorField::Utf8 {
                            if bytes.len() > edit.len as usize {
                                self.status_message = format!(
                                    "Tree edit rejected: {} B exceeds fixed {} B field",
                                    bytes.len(),
                                    edit.len
                                );
                                return Task::none();
                            }
                            bytes.resize(edit.len as usize, 0);
                        } else if bytes.len() as u64 != edit.len {
                            self.status_message = format!(
                                "Tree edit width mismatch: expected {} B, got {} B",
                                edit.len,
                                bytes.len()
                            );
                            return Task::none();
                        }
                        if let Err(err) = self.doc.overwrite(edit.offset, &bytes) {
                            self.status_message = format!("Tree write failed: {err}");
                            return Task::none();
                        }
                        self.node_edit = None;
                        self.nibble_low = false;
                        self.refresh_grid();
                        self.status_message = format!(
                            "Updated tree field ({} B at 0x{:X})",
                            bytes.len(),
                            edit.offset
                        );
                        self.after_doc_edit_tasks()
                    }
                    Err(err) => {
                        self.status_message = err.to_string();
                        Task::none()
                    }
                }
            }
            Message::ApplyNodeRepair {
                offset,
                bytes,
                label,
            } => {
                if self.doc.read_only() {
                    self.status_message = "Read-only mode: checksum repair disabled".to_owned();
                    return Task::none();
                }
                if let Err(err) = self.doc.overwrite(offset, &bytes) {
                    self.status_message = format!("Checksum repair failed: {err}");
                    return Task::none();
                }
                self.node_edit = None;
                self.nibble_low = false;
                self.refresh_grid();
                self.status_message = format!("Repaired checksum for {label} at 0x{offset:X}");
                self.after_doc_edit_tasks()
            }
            Message::SetTextEncoding(enc) => {
                if self.grid_config.text_encoding != enc {
                    self.grid_config.text_encoding = enc;
                    self.config.text_encoding = enc;
                    self.save_config();
                    self.refresh_grid();
                    self.refresh_right_grid();
                    self.status_message = format!("Text column encoding: {}", enc.label());
                }
                Task::none()
            }
            Message::SetBookmarkColor(color) => {
                self.bookmark_color = color;
                Task::none()
            }
            Message::ToggleDiffHunksDrawer => {
                if let Some(diff) = &mut self.diff {
                    diff.hunks_drawer_open = !diff.hunks_drawer_open;
                    self.recompute_grid_layout();
                }
                Task::none()
            }
            Message::DiffJumpHunk(idx) => self.jump_diff_hunk_index(idx),
            Message::DiffMergeHunkToLeft(idx) => self.merge_diff_hunk_to_left(idx),
            Message::ToggleSplitView => {
                if self.split.is_some() {
                    self.split = None;
                    self.status_message = "Closed split view".to_owned();
                } else if self.diff.is_some() {
                    self.status_message = "Close binary diff before enabling Split View".to_owned();
                } else {
                    self.init_split_pane();
                    self.status_message =
                        "Split view enabled (independent cursor & scroll)".to_owned();
                }
                self.refresh_grid();
                Task::none()
            }
            Message::SplitPressed(pos) => {
                self.open_menu = None;
                self.context_menu = None;
                self.results_filter_focused = false;
                if let Some(split) = &mut self.split {
                    split.hovered_point = None;
                    split.hovered_offset = None;
                    if let Some((off, _)) = split.renderer.hit_test(
                        pos.x,
                        pos.y,
                        &self.grid_config,
                        split.top_row,
                        self.doc.len(),
                    ) {
                        split.cursor = off;
                        split.selection_anchor = Some(off);
                        split.selection = None;
                        self.refresh_split_grid();
                    }
                }
                Task::none()
            }
            Message::SplitDragged(pos) => {
                if self.doc.is_empty() {
                    return Task::none();
                }
                if let Some(split) = &mut self.split {
                    split.hovered_point = None;
                    split.hovered_offset = None;
                    if let Some((off, _)) = split.renderer.hit_test(
                        pos.x,
                        pos.y,
                        &self.grid_config,
                        split.top_row,
                        self.doc.len(),
                    ) {
                        let anchor = split.selection_anchor.unwrap_or(split.cursor);
                        split.cursor = off;
                        split.selection = Some((anchor.min(off), anchor.max(off)));
                        self.refresh_split_grid();
                    }
                }
                Task::none()
            }
            Message::SplitScrolled(dy) => {
                self.context_menu = None;
                let delta_rows = if dy > 0.0 {
                    -(dy.ceil() as i64)
                } else {
                    (-dy).ceil() as i64
                };
                let max_top = self.max_top_row();
                if let Some(split) = &mut self.split {
                    split.top_row = scroll_row_value(split.top_row, delta_rows, max_top);
                    self.refresh_split_grid();
                    self.refresh_hover();
                }
                Task::none()
            }
            Message::SplitHovered(pos) => {
                if let Some(split) = &mut self.split {
                    split.hovered_point = pos;
                    split.hovered_offset = pos.and_then(|p| {
                        split
                            .renderer
                            .hit_test(p.x, p.y, &self.grid_config, split.top_row, self.doc.len())
                            .map(|(off, _)| off)
                    });
                }
                Task::none()
            }
            Message::SplitScrollbarMoved(row) => {
                let max_top = self.max_top_row();
                if let Some(split) = &mut self.split {
                    split.top_row = row.min(max_top);
                    self.refresh_split_grid();
                    self.refresh_hover();
                }
                Task::none()
            }
            Message::RequestSaveWorkspace => Task::perform(
                async {
                    rfd::AsyncFileDialog::new()
                        .set_file_name("session.nybble-workspace.toml")
                        .save_file()
                        .await
                        .map(|f| f.path().to_path_buf())
                },
                Message::SaveWorkspacePicked,
            ),
            Message::SaveWorkspacePicked(Some(path)) => {
                let mut ws = self.build_workspace_file();
                let open = OpenFiles::new(ws.tabs.iter().map(|tab| tab.path.as_path()));
                let target = file_identity(&path);
                // Saving over the workspace that was loaded keeps the tabs it lists but did not
                // open, instead of silently shrinking it. Over another workspace file (or over
                // that one in a later run, which restored only the tabs it opened), the save
                // says which of the tabs it lists are not open, and so are dropped.
                let carried = self
                    .unopened_workspace_tabs
                    .as_ref()
                    .is_some_and(|unopened| unopened.source == target);
                let not_open_note = if carried {
                    None
                } else {
                    self.tabs_not_open_note(&path, &open)
                };
                let mut unopened = self
                    .unopened_workspace_tabs
                    .as_mut()
                    .filter(|unopened| unopened.source == target);
                let (kept, dropped) = match unopened.as_deref_mut() {
                    Some(unopened) => {
                        // A file open in a tab (opened since, or also listed among the tabs
                        // that were opened) is written once, for its tab.
                        unopened.forget_open(&open);
                        ws.tabs.extend(unopened.tabs.iter().cloned());
                        (unopened.tabs.len(), unopened.dropped)
                    }
                    None => (0, 0),
                };
                match ws.save_to_path(&path) {
                    Ok(()) => {
                        // The file no longer lists the tabs dropped beyond the ones kept.
                        if let Some(unopened) = unopened {
                            unopened.dropped = 0;
                        }
                        self.status_message = format!("Saved workspace to {}", path.display());
                        if let Some(note) = not_open_note {
                            self.status_message.push_str(&note);
                        }
                        // Those dropped come after the first `MAX_UNOPENED_WORKSPACE_TABS` tabs it
                        // lists that were not opened, which are kept unless their file was opened
                        // since: none may be left.
                        let beyond = MAX_UNOPENED_WORKSPACE_TABS;
                        let note = match (kept, dropped) {
                            (0, 0) => String::new(),
                            (0, dropped) => format!(
                                " (dropped the {dropped} tab(s) it listed that were not opened, \
                                 beyond the first {beyond})"
                            ),
                            (kept, 0) => {
                                format!(" (kept the {kept} tab(s) it lists that were not opened)")
                            }
                            (kept, dropped) => format!(
                                " (kept the {kept} tab(s) it lists that were not opened; dropped \
                                 {dropped} more, beyond the first {beyond})"
                            ),
                        };
                        self.status_message.push_str(&note);
                    }
                    Err(err @ WorkspaceSaveError::TooLarge { .. }) => {
                        self.status_message =
                            format!("Workspace not saved to {}: {err}", path.display());
                    }
                    Err(WorkspaceSaveError::Failed(err)) => {
                        self.status_message = err;
                    }
                }
                Task::none()
            }
            Message::SaveWorkspacePicked(None) => Task::none(),
            Message::RequestOpenWorkspace => {
                if self.save_in_progress() {
                    self.status_message =
                        "Wait for active save to finish before opening workspace".to_owned();
                    return Task::none();
                }
                self.open_menu = None;
                if let Some(dirty_idx) = self.first_dirty_tab_index() {
                    let switch_task = if dirty_idx != self.active_tab_index() {
                        self.switch_to_tab(dirty_idx)
                    } else {
                        Task::none()
                    };
                    self.pending_confirm = Some(PendingAction::OpenWorkspaceDialog);
                    self.recompute_grid_layout();
                    self.status_message = "Save changes before opening workspace?".to_owned();
                    return switch_task;
                }
                pick_open_workspace_task()
            }
            Message::OpenWorkspacePicked(Some(path)) => {
                // Fail before asking to save changes for a workspace that cannot be loaded anyway.
                if let Err(err) = ensure_workspace_file(&path) {
                    self.status_message = err;
                    return Task::none();
                }
                if self.save_in_progress() {
                    self.status_message =
                        "Wait for active save to finish before opening workspace".to_owned();
                    return Task::none();
                }
                if let Some(dirty_idx) = self.first_dirty_tab_index() {
                    if let Err(err) = self.check_workspace_loadable(&path) {
                        self.status_message = err;
                        return Task::none();
                    }
                    let switch_task = if dirty_idx != self.active_tab_index() {
                        self.switch_to_tab(dirty_idx)
                    } else {
                        Task::none()
                    };
                    self.pending_confirm = Some(PendingAction::OpenWorkspacePath(path));
                    self.recompute_grid_layout();
                    self.status_message = "Save changes before opening workspace?".to_owned();
                    return switch_task;
                }
                let (_, ws_task) = self.load_workspace_now(&path);
                ws_task
            }
            Message::OpenWorkspacePicked(None) => Task::none(),
            Message::ToggleHistogramScale => {
                self.histogram_log_scale = !self.histogram_log_scale;
                self.status_message = if self.histogram_log_scale {
                    "Histogram scale: Log".to_owned()
                } else {
                    "Histogram scale: Linear".to_owned()
                };
                Task::none()
            }
            Message::HistogramHovered(bin) => {
                self.histogram_hover = bin;
                Task::none()
            }
            Message::ComputeFileStats => {
                self.file_stats_requested = true;
                self.selection = None;
                self.selection_anchor = None;
                self.open_menu = None;
                self.refresh_grid();
                self.refresh_selection_stats()
            }
            Message::ClearFileStats => {
                self.file_stats_requested = false;
                self.open_menu = None;
                self.refresh_selection_stats()
            }
            Message::DiffWithTab(tab_idx) => {
                self.open_menu = None;
                self.context_menu = None;
                if tab_idx == self.active_tab_index() {
                    self.status_message = "Cannot compare a tab with itself".to_owned();
                    return Task::none();
                }
                let Some(tab) = self.tab_snapshot_at(tab_idx) else {
                    self.status_message = "Selected tab is no longer open".to_owned();
                    return Task::none();
                };
                let right_doc = tab.doc.read_only_clone();
                let dirty_suffix = if tab.doc.is_dirty() { " *" } else { "" };
                let label = format!(
                    "Tab #{}: {}{}",
                    tab_idx + 1,
                    tab_label(&tab.doc, tab.tab_title.as_deref()),
                    dirty_suffix
                );
                self.init_diff_session(right_doc, label, false);
                self.spawn_diff_task()
            }
            Message::OpenBar(bar) => self.open_bar(bar),
            Message::CopyOffset(off) => {
                let txt = format!("0x{off:X}");
                self.status_message = format!("Copied offset {txt}");
                clipboard::write(txt)
            }
            Message::CopyDiffRight(fmt) => {
                let Some(diff) = &self.diff else {
                    return Task::none();
                };
                let (start, len) = match diff.right_selection {
                    Some((a, b)) => {
                        let s = a.min(b);
                        let e = a.max(b);
                        (s, (e - s + 1).min(64 * 1024) as usize)
                    }
                    None => (diff.right_cursor, 1),
                };
                let bytes = diff.right_doc.read_vec(start, len).unwrap_or_default();
                let txt = format_bytes_at(&bytes, fmt, start);
                if let Some(err) = copy_format_error(fmt, &txt) {
                    self.status_message = format!("Copy from Right diff as {fmt:?} failed: {err}");
                    return Task::none();
                }
                self.status_message = format!(
                    "Copied {} byte(s) from Right diff as {:?}",
                    bytes.len(),
                    fmt
                );
                clipboard::write(txt)
            }
            Message::ZeroSelectionOrCursor => {
                if self.doc.read_only() {
                    self.status_message = "Read-only mode: zero fill disabled".to_owned();
                    return Task::none();
                }
                if self.doc.is_empty() {
                    return Task::none();
                }
                let (s, e) = self
                    .selection
                    .map(|(a, b)| (a.min(b), a.max(b)))
                    .unwrap_or((self.cursor, self.cursor));
                match self.doc.fill_range(s, e, &FillPattern::Bytes(vec![0])) {
                    Ok(n) => {
                        self.inspector_edit = None;
                        self.nibble_low = false;
                        self.refresh_grid();
                        self.status_message = format!("Zeroed {n} byte(s) at 0x{s:X}");
                        self.after_doc_edit_tasks()
                    }
                    Err(err) => {
                        self.status_message = format!("Zero fill failed: {err}");
                        Task::none()
                    }
                }
            }
            Message::DeleteSelection => {
                if self.doc.read_only() {
                    self.status_message = "Read-only mode: delete disabled".to_owned();
                    return Task::none();
                }
                self.delete_active_selection()
            }
            Message::SearchSelectedBytes => {
                let bytes = self.selected_or_cursor_bytes(64);
                if bytes.is_empty() {
                    self.status_message = "No bytes available to search".to_owned();
                    return Task::none();
                }
                self.search_mode = SearchMode::Hex;
                self.search_input = format_bytes(&bytes, CopyFormat::SpacedHex);
                let open_task = self.open_bar(ActiveBar::Search);
                let search_task = self.start_search(SearchDirection::Forward);
                Task::batch([open_task, search_task])
            }
            Message::SelectAll => {
                if self.doc.is_empty() {
                    return Task::none();
                }
                let last = self.doc.len().saturating_sub(1);
                self.selection_anchor = Some(0);
                self.selection = Some((0, last));
                self.cursor = last;
                self.nibble_low = false;
                self.inspector_edit = None;
                self.node_edit = None;
                self.refresh_grid();
                self.status_message = format!("Selected all {} byte(s)", self.doc.len());
                self.refresh_selection_stats()
            }
            Message::OpenSelectionInTab => {
                let Some((a, b)) = self.selection else {
                    self.status_message =
                        "Select a byte range first to open in a new tab".to_owned();
                    return Task::none();
                };
                let start = a.min(b);
                let len = a.max(b).saturating_sub(start).saturating_add(1);
                self.open_slice_in_new_tab(start, len, None)
            }
            Message::OpenSliceInTab {
                offset,
                length,
                label,
            } => self.open_slice_in_new_tab(offset, length, label),
            Message::ToggleCommandPalette => {
                if self.command_palette_open {
                    self.command_palette_open = false;
                    Task::none()
                } else {
                    self.open_menu = None;
                    self.context_menu = None;
                    self.clear_integrity_checklist();
                    self.schema_manager_open = false;
                    self.settings_open = false;
                    self.results_filter_focused = false;
                    self.command_palette_open = true;
                    self.command_palette_query.clear();
                    self.command_palette_selected = 0;
                    focus(Id::new(PALETTE_INPUT_ID))
                }
            }
            Message::CloseCommandPalette => {
                self.command_palette_open = false;
                Task::none()
            }
            Message::CommandPaletteQueryChanged(query) => {
                self.command_palette_query = query;
                self.command_palette_selected = 0;
                Task::none()
            }
            Message::CommandPaletteMoveSelection(delta) => {
                let (items, _) = self.build_palette_items();
                let count = filter_and_rank(items, &self.command_palette_query, 24).len();
                if count == 0 {
                    self.command_palette_selected = 0;
                } else {
                    let cur = self.command_palette_selected.min(count - 1) as isize;
                    self.command_palette_selected =
                        (cur + delta as isize).rem_euclid(count as isize) as usize;
                }
                Task::none()
            }
            Message::CommandPaletteExecuteSelected => {
                let (items, _) = self.build_palette_items();
                let mut filtered = filter_and_rank(items, &self.command_palette_query, 24);
                self.command_palette_open = false;
                if filtered.is_empty() {
                    return Task::none();
                }
                let idx = self.command_palette_selected.min(filtered.len() - 1);
                let chosen = filtered.swap_remove(idx);
                self.update(chosen.action)
            }
            Message::CommandPaletteInvoke(inner) => {
                self.command_palette_open = false;
                self.update(*inner)
            }
            Message::RunIntegrityCheck => {
                self.open_menu = None;
                self.context_menu = None;
                self.command_palette_open = false;
                let report = self.scan_active_integrity();
                let not_checked = not_checked_note(&report);
                if !report.issues.is_empty() {
                    let count = report.issues.len();
                    let target = IntegrityChecklistTarget::ManualOnly;
                    self.open_integrity_checklist(report.issues, target);
                    self.status_message = format!("Found {count} integrity issue(s)");
                } else {
                    self.clear_integrity_checklist();
                    self.status_message = if not_checked.is_some() {
                        "Integrity check incomplete — no issues found so far"
                    } else if report.checked == 0 {
                        "Nothing to check — no checksum or size field that Nybble verifies"
                    } else {
                        "Integrity check passed — no broken checksums or headers found"
                    }
                    .to_owned();
                }
                append_status_note(&mut self.status_message, not_checked.as_deref());
                Task::none()
            }
            Message::IntegrityToggleItem(idx) => {
                if let Some(state) = &mut self.integrity_checklist
                    && let Some(flag) = state.selected.get_mut(idx)
                {
                    *flag = !*flag;
                }
                Task::none()
            }
            Message::IntegritySelectAll(val) => {
                if let Some(state) = &mut self.integrity_checklist {
                    state.selected.fill(val);
                }
                Task::none()
            }
            Message::IntegrityJumpToIssue(idx) => {
                let target_span = self.integrity_checklist.as_ref().and_then(|state| {
                    state.issues.get(idx).map(|issue| {
                        (
                            issue.offset,
                            issue.expected_bytes.len() as u64,
                            issue.label.clone(),
                        )
                    })
                });
                if let Some((offset, len, label)) = target_span
                    && offset < self.doc.len()
                {
                    let end = offset
                        .saturating_add(len.saturating_sub(1))
                        .min(self.doc.len().saturating_sub(1));
                    self.jump_to(offset, Some((offset, end)));
                    self.status_message = format!("Jumped to {label} at 0x{offset:X}");
                    return self.refresh_selection_stats();
                }
                Task::none()
            }
            Message::IntegrityRepairAndContinue => {
                let Some(state) = self.integrity_checklist.take() else {
                    return Task::none();
                };
                let patches: Vec<(u64, Vec<u8>)> = state
                    .issues
                    .into_iter()
                    .zip(state.selected)
                    .filter(|(_, checked)| *checked)
                    .map(|(issue, _)| (issue.offset, issue.expected_bytes))
                    .collect();

                if !patches.is_empty() {
                    if self.doc.read_only() {
                        self.after_save_action = None;
                        self.status_message =
                            "Read-only mode: cannot apply integrity repairs".to_owned();
                        return Task::none();
                    }
                    let repaired = match self.doc.overwrite_spans(&patches) {
                        Ok(n) => n,
                        Err(err) => {
                            self.after_save_action = None;
                            self.status_message = format!("Integrity repair failed: {err}");
                            return Task::none();
                        }
                    };
                    self.node_edit = None;
                    self.inspector_edit = None;
                    self.nibble_low = false;
                    self.refresh_grid();
                    let edit_task = self.after_doc_edit_tasks();
                    return match state.target {
                        IntegrityChecklistTarget::SaveExisting => {
                            Task::batch([edit_task, self.perform_save_direct()])
                        }
                        IntegrityChecklistTarget::SaveAs(path) => {
                            Task::batch([edit_task, self.start_streaming_save(path)])
                        }
                        IntegrityChecklistTarget::ManualOnly => {
                            self.status_message =
                                format!("Repaired {repaired} integrity issue(s) (1 undo step)");
                            edit_task
                        }
                    };
                }

                match state.target {
                    IntegrityChecklistTarget::SaveExisting => self.perform_save_direct(),
                    IntegrityChecklistTarget::SaveAs(path) => self.start_streaming_save(path),
                    IntegrityChecklistTarget::ManualOnly => {
                        self.status_message = "No integrity repairs selected".to_owned();
                        Task::none()
                    }
                }
            }
            Message::IntegritySaveAnyway => {
                let Some(state) = self.integrity_checklist.take() else {
                    return Task::none();
                };
                match state.target {
                    IntegrityChecklistTarget::SaveExisting => self.perform_save_direct(),
                    IntegrityChecklistTarget::SaveAs(path) => self.start_streaming_save(path),
                    IntegrityChecklistTarget::ManualOnly => Task::none(),
                }
            }
            Message::IntegrityDismiss => {
                if let Some(state) = self.integrity_checklist.take() {
                    if matches!(state.target, IntegrityChecklistTarget::ManualOnly) {
                        self.status_message = "Closed integrity check".to_owned();
                    } else {
                        self.after_save_action = None;
                        self.status_message = "Save cancelled".to_owned();
                    }
                }
                Task::none()
            }
            Message::ToggleWatchMode => {
                self.open_menu = None;
                self.context_menu = None;
                self.command_palette_open = false;
                if self.watch_mode {
                    self.watch_mode = false;
                    if self.watch_delta.is_none() {
                        self.watch_prev_doc = None;
                    }
                    self.recompute_grid_layout();
                    self.status_message = "Watch Mode OFF".to_owned();
                    Task::none()
                } else {
                    let Some(path) = self.doc.path().map(|p| p.to_path_buf()) else {
                        self.status_message =
                            "Save file to disk before enabling Watch Mode".to_owned();
                        return Task::none();
                    };
                    self.watch_mode = true;
                    self.status_message =
                        format!("Watch Mode ON — auto-reloading {}", path.display());
                    self.poll_watched_file()
                }
            }
            Message::WatchTick => self.poll_watched_file(),
            Message::WatchDeltaCompleted {
                generation,
                summary,
            } => {
                if generation == self.watch_delta_gen {
                    self.status_message = format_watch_delta_status(&summary);
                    self.watch_delta = Some(summary);
                    self.recompute_grid_layout();
                }
                Task::none()
            }
            Message::WatchJumpFirstChange => {
                if let Some(delta) = &self.watch_delta
                    && let Some(off) = delta.first_change_offset
                {
                    if self.doc.is_empty() {
                        return Task::none();
                    }
                    let max_off = self.doc.len() - 1;
                    let clamped = off.min(max_off);
                    let len = delta.first_change_len.max(1);
                    let end = clamped.saturating_add(len - 1).min(max_off);
                    self.jump_to(clamped, Some((clamped, end)));
                    self.status_message = format!("Jumped to first build change at 0x{clamped:X}");
                    return self.refresh_selection_stats();
                }
                Task::none()
            }
            Message::WatchDiffPrevious => {
                if let Some(prev) = self.watch_prev_doc.as_ref().map(|d| d.read_only_clone()) {
                    self.init_diff_session(prev, "Previous Build (Watch)".to_owned(), false);
                    return self.spawn_diff_task();
                }
                self.status_message = "No previous build snapshot recorded yet".to_owned();
                Task::none()
            }
            Message::DismissWatchDelta => {
                self.watch_delta = None;
                self.watch_prev_doc = None;
                self.recompute_grid_layout();
                Task::none()
            }
            Message::CopyLayoutExport(fmt) => match self.build_active_layout_export(fmt) {
                Ok(rendered) => {
                    let lines = rendered.lines().count();
                    self.status_message =
                        format!("Copied {} ({lines} line(s))", fmt.display_name());
                    clipboard::write(rendered)
                }
                Err(err) => {
                    self.status_message = err;
                    Task::none()
                }
            },
            Message::RequestExportLayout(fmt) => match self.build_active_layout_export(fmt) {
                Ok(_) => pick_export_layout_task(fmt),
                Err(err) => {
                    self.status_message = err;
                    Task::none()
                }
            },
            Message::ExportLayoutPicked(fmt, Some(path)) => {
                match self.build_active_layout_export(fmt) {
                    Ok(rendered) => match write_bytes_atomic(&path, rendered.as_bytes()) {
                        Ok(()) => {
                            self.status_message =
                                format!("Exported {} to {}", fmt.display_name(), path.display());
                        }
                        Err(err) => {
                            self.status_message = format!("Export failed: {err}");
                        }
                    },
                    Err(err) => {
                        self.status_message = err;
                    }
                }
                Task::none()
            }
            Message::ExportLayoutPicked(_, None) => Task::none(),
            Message::OpenSchemaManager => {
                self.open_menu = None;
                self.context_menu = None;
                self.command_palette_open = false;
                self.clear_integrity_checklist();
                self.settings_open = false;
                if self.schema_create_name.trim().is_empty()
                    && let Some(stem) = self
                        .doc
                        .path()
                        .and_then(|p| p.file_stem())
                        .and_then(|s| s.to_str())
                {
                    self.schema_create_name = format!("{stem} Format");
                }
                self.schema_manager_open = true;
                Task::none()
            }
            Message::CloseSchemaManager => {
                self.schema_manager_open = false;
                self.last_ksy_warnings.clear();
                Task::none()
            }
            Message::RequestInstallSchema => pick_install_schema_task(),
            Message::InstallSchemaPicked(Some(src)) => self.install_schema_file(&src),
            Message::InstallSchemaPicked(None) => Task::none(),
            Message::RequestImportKsy => pick_import_ksy_task(),
            Message::ImportKsyPicked(Some(src)) => self.import_ksy_schema_file(&src),
            Message::ImportKsyPicked(None) => Task::none(),
            Message::RequestExportHexDump => {
                if self.doc.is_empty() {
                    self.status_message = "Document is empty; nothing to export".to_owned();
                    return Task::none();
                }
                pick_export_hex_dump_task()
            }
            Message::ExportHexDumpPicked(Some(dest)) => self.export_hex_dump_to_file(&dest),
            Message::ExportHexDumpPicked(None) => Task::none(),
            Message::HexDumpExportCompleted {
                generation,
                path,
                bytes_len,
                markdown,
                result,
            } => {
                if generation != self.op_gen {
                    return Task::none();
                }
                self.active_cancel = None;
                self.active_progress = None;
                let kind_label = if markdown {
                    "Markdown table"
                } else {
                    "hex dump"
                };
                match result {
                    Ok(()) => {
                        self.status_message = format!(
                            "Exported {bytes_len} byte(s) as {kind_label} -> {}",
                            path.display()
                        );
                    }
                    Err(e) => {
                        self.status_message = format!("Export Hex Dump failed: {e}");
                    }
                }
                Task::none()
            }
            Message::RemoveInstalledSchema(path) => self.remove_installed_schema(&path),
            Message::ApplyInstalledSchema(id) => {
                let Some(spec) = self.schema_registry.find_by_id(&id) else {
                    self.status_message = format!("Schema '{id}' is not loaded");
                    return Task::none();
                };
                self.explicit_schema_path = self
                    .installed_schemas
                    .iter()
                    .find(|e| e.id == id)
                    .map(|e| e.path.clone());
                self.status_message = format!("Applied schema '{}'", spec.name);
                self.explicit_schema = Some(spec);
                self.explicit_format = None;
                self.schema_manager_open = false;
                self.spawn_parse_task()
            }
            Message::SchemaCreateNameChanged(val) => {
                self.schema_create_name = val;
                Task::none()
            }
            Message::CreateStarterSchemaFromFile => self.create_starter_schema_from_file(),
            Message::CopySchemasDirPath => {
                let Some(cfg_dir) = &self.config_dir else {
                    self.status_message = "User config directory unavailable".to_owned();
                    return Task::none();
                };
                let user_dir = user_schemas_dir(cfg_dir);
                let _ = std::fs::create_dir_all(&user_dir);
                let txt = user_dir.to_string_lossy().into_owned();
                self.status_message = format!("Copied schemas path: {txt}");
                clipboard::write(txt)
            }
            Message::OpenSchemasFolder => {
                let Some(cfg_dir) = &self.config_dir else {
                    self.status_message = "User config directory unavailable".to_owned();
                    return Task::none();
                };
                let user_dir = user_schemas_dir(cfg_dir);
                if let Err(err) = std::fs::create_dir_all(&user_dir) {
                    self.status_message = format!("Failed to create schemas folder: {err}");
                    return Task::none();
                }
                match open_folder_in_os(&user_dir) {
                    Ok(()) => {
                        self.status_message = format!("Opened {}", user_dir.display());
                    }
                    Err(err) => {
                        self.status_message = format!("Could not open folder: {err}");
                    }
                }
                Task::none()
            }
            Message::ToggleSettings => {
                if self.settings_open {
                    self.settings_open = false;
                } else {
                    self.open_menu = None;
                    self.context_menu = None;
                    self.command_palette_open = false;
                    self.clear_integrity_checklist();
                    self.schema_manager_open = false;
                    self.settings_open = true;
                }
                Task::none()
            }
            Message::CloseSettings => {
                self.settings_open = false;
                Task::none()
            }
            Message::SetLowercaseHex(val) => {
                self.config.lowercase_hex = val;
                self.sync_grid_prefs_from_config();
                self.save_config();
                self.refresh_grid();
                self.refresh_right_grid();
                self.status_message = if val {
                    "Hex digits: lowercase".to_owned()
                } else {
                    "Hex digits: UPPERCASE".to_owned()
                };
                Task::none()
            }
            Message::SetDimNullBytes(val) => {
                self.config.dim_null_bytes = val;
                self.sync_grid_prefs_from_config();
                self.save_config();
                self.refresh_grid();
                self.refresh_right_grid();
                self.status_message = if val {
                    "Dim 0x00 null bytes: ON".to_owned()
                } else {
                    "Dim 0x00 null bytes: OFF".to_owned()
                };
                Task::none()
            }
            Message::SetShowStructureTints(val) => {
                self.config.show_structure_tints = val;
                self.sync_grid_prefs_from_config();
                self.save_config();
                self.refresh_grid();
                self.refresh_right_grid();
                self.status_message = if val {
                    "Structure color tints: ON".to_owned()
                } else {
                    "Structure color tints: OFF".to_owned()
                };
                Task::none()
            }
            Message::SetShowTextColumn(val) => {
                self.config.show_text_column = val;
                self.sync_grid_prefs_from_config();
                self.save_config();
                self.refresh_grid();
                self.refresh_right_grid();
                self.status_message = if val {
                    "Text column: SHOWN".to_owned()
                } else {
                    "Text column: HIDDEN".to_owned()
                };
                Task::none()
            }
            Message::SetDefaultReadOnly(val) => {
                self.config.default_read_only = val;
                self.save_config();
                self.status_message = if val {
                    "New files will open read-only by default".to_owned()
                } else {
                    "New files will open writable by default".to_owned()
                };
                Task::none()
            }
            Message::SetDefaultEditMode(mode) => {
                self.config.default_edit_mode = mode.into();
                self.save_config();
                self.status_message = format!("Default edit mode: {:?}", mode);
                Task::none()
            }
            Message::SetPreSaveIntegrityCheck(val) => {
                self.config.pre_save_integrity_check = val;
                self.save_config();
                self.status_message = if val {
                    "Pre-save integrity checklist: ON".to_owned()
                } else {
                    "Pre-save integrity checklist: OFF".to_owned()
                };
                Task::none()
            }
            Message::SetWatchPollMs(ms) => {
                let sanitized = match ms {
                    300 | 600 | 1500 => ms,
                    _ => 600,
                };
                self.config.watch_poll_ms = sanitized;
                self.save_config();
                self.status_message = format!("Watch poll interval: {sanitized} ms");
                Task::none()
            }
            Message::SetMemoryProfile(profile) => {
                self.config.memory_profile = profile;
                self.apply_memory_profile_to_all_tabs();
                self.save_config();
                self.status_message = format!("Memory limit profile: {}", profile.summary());
                self.refresh_selection_stats()
            }
            Message::SetFontSize(size) => {
                self.apply_font_size(size);
                Task::none()
            }
            Message::ZoomIn => {
                let next = self.config.font_size.zoom_in();
                self.apply_font_size(next);
                Task::none()
            }
            Message::ZoomOut => {
                let next = self.config.font_size.zoom_out();
                self.apply_font_size(next);
                Task::none()
            }
            Message::ZoomReset => {
                self.apply_font_size(HexFontSize::Normal);
                Task::none()
            }
            Message::SetRestoreLastSession(val) => {
                self.config.restore_last_session = val;
                self.save_config();
                if val {
                    self.status_message = "Session auto-restore on launch: ON".to_owned();
                    self.persist_last_session();
                } else {
                    if let Some(dir) = &self.config_dir {
                        let _ = std::fs::remove_file(last_session_path(dir));
                    }
                    self.last_session_note = None;
                    self.status_message = "Session auto-restore on launch: OFF".to_owned();
                }
                Task::none()
            }
            Message::RequestRevertToSaved => {
                if self.save_in_progress() {
                    self.status_message =
                        "Wait for active save to finish before reverting".to_owned();
                    return Task::none();
                }
                if !self.doc.is_dirty() {
                    self.status_message = "No unsaved edits to revert".to_owned();
                    return Task::none();
                }
                self.close_all_modals();
                self.pending_confirm = Some(PendingAction::RevertToSaved);
                self.recompute_grid_layout();
                self.status_message =
                    "Discard all unsaved edits and revert to last saved state?".to_owned();
                Task::none()
            }
            Message::ClearPageCaches => {
                let freed = self.total_cached_page_bytes();
                self.clear_all_page_caches();
                self.status_message = if freed > 0 {
                    format!(
                        "Freed {} of cached file pages",
                        fmt_bytes_human(freed as u64)
                    )
                } else {
                    "Page cache already empty".to_owned()
                };
                Task::none()
            }
            Message::ClearRecentFiles => {
                self.config.recent_files.clear();
                self.save_config();
                self.status_message = "Cleared recent files list".to_owned();
                Task::none()
            }
            Message::ResetSettingsToDefaults => {
                let recent = std::mem::take(&mut self.config.recent_files);
                self.config = AppConfig::default();
                self.config.recent_files = recent;
                self.theme_mode = self.config.theme;
                self.endianness = self.config.endianness.into();
                self.sync_grid_prefs_from_config();
                let bpr = self.grid_config.bytes_per_row as u64;
                let max_top = self.max_top_row();
                self.top_row = (self.cursor / bpr).min(max_top);
                self.ensure_cursor_visible();
                if let Some(split) = &mut self.split {
                    split.top_row = (split.cursor / bpr).min(max_top);
                }
                if let Some(diff) = &mut self.diff {
                    let right_max =
                        total_rows_for(diff.right_doc.len(), self.grid_config.bytes_per_row)
                            .saturating_sub(self.grid_config.visible_rows as u64);
                    diff.right_top_row = (diff.right_cursor / bpr).min(right_max);
                }
                self.apply_memory_profile_to_all_tabs();
                self.save_config();
                if let Some(dir) = &self.config_dir {
                    let _ = std::fs::remove_file(last_session_path(dir));
                }
                self.refresh_grid();
                self.refresh_right_grid();
                self.status_message = "Restored default settings".to_owned();
                self.refresh_selection_stats()
            }
            Message::OpenConfigFolder => {
                let Some(cfg_dir) = &self.config_dir else {
                    self.status_message = "User config directory unavailable".to_owned();
                    return Task::none();
                };
                if let Err(err) = std::fs::create_dir_all(cfg_dir) {
                    self.status_message = format!("Failed to create config folder: {err}");
                    return Task::none();
                }
                match open_folder_in_os(cfg_dir) {
                    Ok(()) => {
                        self.status_message = format!("Opened {}", cfg_dir.display());
                    }
                    Err(err) => {
                        self.status_message = format!("Could not open folder: {err}");
                    }
                }
                Task::none()
            }
            Message::CopyConfigDirPath => {
                let Some(cfg_dir) = &self.config_dir else {
                    self.status_message = "User config directory unavailable".to_owned();
                    return Task::none();
                };
                let _ = std::fs::create_dir_all(cfg_dir);
                let txt = cfg_dir.to_string_lossy().into_owned();
                self.status_message = format!("Copied config folder path: {txt}");
                clipboard::write(txt)
            }
        }
    }

    pub fn view(&self) -> Element<'_, Message> {
        let mode = self.theme_mode;
        let toolbar = self.view_toolbar();
        let confirm_bar = self.view_confirm_bar();
        let external_banner = self.view_external_banner();
        let watch_banner = self.view_watch_delta_banner();
        let diff_bar = self.view_diff_bar();
        let active_bar = self.view_active_bar();

        let left_rows = self.total_rows();
        let right_rows = self
            .diff
            .as_ref()
            .map(|d| total_rows_for(d.right_doc.len(), self.grid_config.bytes_per_row))
            .unwrap_or(0);
        let scroll_top = match &self.diff {
            Some(d) if d.sync_scroll => self.top_row.max(d.right_top_row),
            _ => self.top_row,
        };
        let scroll_math = VirtualScrollMath {
            top_row: scroll_top,
            total_rows: left_rows.max(right_rows),
            visible_rows: self.grid_config.visible_rows as u64,
        };

        let hex_canvas = canvas(HexGridCanvas {
            grid: &self.rendered_grid,
            on_press: Box::new(Message::GridPressed),
            on_right_press: Some(Box::new(|local, window| Message::GridRightPressed {
                local,
                window,
            })),
            on_drag: Box::new(Message::GridDragged),
            on_scroll: Box::new(Message::GridScrolled),
            on_hover: Box::new(Message::GridHovered),
        })
        .width(Length::Fixed(self.rendered_grid.logical_width))
        .height(Length::Fixed(self.rendered_grid.logical_height));

        let (track_color, thumb_color) = theme::scrollbar_colors(mode);
        let minimap_overlay = Some(MinimapOverlay {
            entropy: &self.minimap_buckets,
            spans: &self.spans,
            bookmarks: self
                .bookmarks
                .iter()
                .map(|b| (b.offset, b.color.marker_rgb()))
                .collect(),
            diff_spans: self
                .diff
                .as_ref()
                .map(|d| d.left_diff_spans.as_slice())
                .unwrap_or(&[]),
            doc_len: self.doc.len(),
            palette: GridPalette::for_mode(mode),
        });
        let scrollbar_canvas = canvas(VirtualScrollbar {
            math: scroll_math,
            on_scroll: Box::new(Message::ScrollbarMoved),
            track_color,
            thumb_color,
            minimap: minimap_overlay,
        })
        .width(Length::Fixed(22.0))
        .height(Length::Fixed(self.rendered_grid.logical_height));

        let hex_scroll = scrollable(hex_canvas)
            .direction(scrollable::Direction::Horizontal(
                scrollable::Scrollbar::new(),
            ))
            .width(Length::Fill)
            .height(Length::Fill);

        let main_split: Element<'_, Message> = if let Some(diff) = &self.diff {
            let left_title = if diff.is_unsaved_diff {
                "Modified (Left)"
            } else {
                "Base (Left)"
            };
            let left_panel = column![
                text(format!("{left_title} — {} B", self.doc.len())).size(12),
                container(hex_scroll)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .style(move |_| theme::panel_card(mode)),
            ]
            .spacing(3);

            let right_canvas = canvas(HexGridCanvas {
                grid: &diff.right_rendered_grid,
                on_press: Box::new(Message::DiffRightPressed),
                on_right_press: Some(Box::new(|local, window| Message::DiffRightRightPressed {
                    local,
                    window,
                })),
                on_drag: Box::new(Message::DiffRightDragged),
                on_scroll: Box::new(Message::DiffRightScrolled),
                on_hover: Box::new(Message::DiffRightHovered),
            })
            .width(Length::Fixed(diff.right_rendered_grid.logical_width))
            .height(Length::Fixed(diff.right_rendered_grid.logical_height));

            let right_scroll = scrollable(right_canvas)
                .direction(scrollable::Direction::Horizontal(
                    scrollable::Scrollbar::new(),
                ))
                .width(Length::Fill)
                .height(Length::Fill);

            let right_panel = column![
                text(format!("{} — {} B", diff.right_label, diff.right_doc.len())).size(12),
                container(right_scroll)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .style(move |_| theme::panel_card(mode)),
            ]
            .spacing(3);

            row![
                container(left_panel)
                    .width(Length::FillPortion(1))
                    .height(Length::Fill),
                scrollbar_canvas,
                container(right_panel)
                    .width(Length::FillPortion(1))
                    .height(Length::Fill),
            ]
            .spacing(4)
            .height(Length::Fill)
            .into()
        } else if let Some(split) = &self.split {
            let split_scroll_math = VirtualScrollMath {
                top_row: split.top_row,
                total_rows: left_rows,
                visible_rows: self.grid_config.visible_rows as u64,
            };
            let split_minimap = Some(MinimapOverlay {
                entropy: &self.minimap_buckets,
                spans: &self.spans,
                bookmarks: self
                    .bookmarks
                    .iter()
                    .map(|b| (b.offset, b.color.marker_rgb()))
                    .collect(),
                diff_spans: &[],
                doc_len: self.doc.len(),
                palette: GridPalette::for_mode(mode),
            });
            let split_canvas = canvas(HexGridCanvas {
                grid: &split.rendered_grid,
                on_press: Box::new(Message::SplitPressed),
                on_right_press: None,
                on_drag: Box::new(Message::SplitDragged),
                on_scroll: Box::new(Message::SplitScrolled),
                on_hover: Box::new(Message::SplitHovered),
            })
            .width(Length::Fixed(split.rendered_grid.logical_width))
            .height(Length::Fixed(split.rendered_grid.logical_height));

            let split_scroll = scrollable(split_canvas)
                .direction(scrollable::Direction::Horizontal(
                    scrollable::Scrollbar::new(),
                ))
                .width(Length::Fill)
                .height(Length::Fill);

            let split_scrollbar = canvas(VirtualScrollbar {
                math: split_scroll_math,
                on_scroll: Box::new(Message::SplitScrollbarMoved),
                track_color,
                thumb_color,
                minimap: split_minimap,
            })
            .width(Length::Fixed(22.0))
            .height(Length::Fixed(split.rendered_grid.logical_height));

            let primary_panel = column![
                text(format!(
                    "Primary @ 0x{:X} — {} B",
                    self.cursor.saturating_add(self.base_address),
                    self.doc.len()
                ))
                .size(11),
                container(hex_scroll)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .style(move |_| theme::panel_card(mode)),
            ]
            .spacing(2);

            let split_panel = column![
                row![
                    text(format!(
                        "Split @ 0x{:X} — {} B",
                        split.cursor.saturating_add(self.base_address),
                        self.doc.len()
                    ))
                    .size(11),
                    Space::new().width(Length::Fill),
                    button(text("Close").size(10))
                        .padding([1, 5])
                        .style(move |_, s| theme::subtle_button(mode, false, s))
                        .on_press(Message::ToggleSplitView),
                ]
                .align_y(Alignment::Center),
                container(split_scroll)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .style(move |_| theme::panel_card(mode)),
            ]
            .spacing(2);

            let sidebar = self.view_sidebar();

            row![
                container(primary_panel)
                    .width(Length::FillPortion(4))
                    .height(Length::Fill),
                scrollbar_canvas,
                container(split_panel)
                    .width(Length::FillPortion(4))
                    .height(Length::Fill),
                split_scrollbar,
                container(sidebar)
                    .width(Length::FillPortion(3))
                    .height(Length::Fill)
                    .padding(8)
                    .style(move |_| theme::sidebar_panel(mode)),
            ]
            .spacing(4)
            .height(Length::Fill)
            .into()
        } else {
            let viewport = row![
                container(hex_scroll)
                    .width(Length::Fill)
                    .height(Length::Fill)
                    .style(move |_| theme::panel_card(mode)),
                scrollbar_canvas,
            ]
            .spacing(2);

            let sidebar = self.view_sidebar();

            row![
                container(viewport)
                    .width(Length::FillPortion(7))
                    .height(Length::Fill),
                container(sidebar)
                    .width(Length::FillPortion(3))
                    .height(Length::Fill)
                    .padding(8)
                    .style(move |_| theme::sidebar_panel(mode)),
            ]
            .spacing(6)
            .height(Length::Fill)
            .into()
        };

        let status = self.view_status_bar();

        let mut body_col = column![].spacing(4);
        if let Some(bar) = self.view_tab_bar() {
            body_col = body_col.push(bar);
        }
        if let Some(bar) = confirm_bar {
            body_col = body_col.push(bar);
        }
        if let Some(bar) = external_banner {
            body_col = body_col.push(bar);
        }
        if let Some(bar) = watch_banner {
            body_col = body_col.push(bar);
        }
        if let Some(bar) = diff_bar {
            body_col = body_col.push(bar);
        }
        if let Some(bar) = active_bar {
            body_col = body_col.push(bar);
        }
        body_col = body_col.push(main_split);
        if let Some(drawer) = self.view_diff_hunks_drawer() {
            body_col = body_col.push(drawer);
        }
        if let Some(drawer) = self.view_results_drawer() {
            body_col = body_col.push(drawer);
        }
        body_col = body_col.push(status);

        let body: Element<'_, Message> = if let Some(menu) = self.open_menu {
            stack![
                body_col,
                mouse_area(Space::new().width(Length::Fill).height(Length::Fill))
                    .on_press(Message::CloseMenu),
                self.view_menu_popover(menu),
            ]
            .height(Length::Fill)
            .width(Length::Fill)
            .into()
        } else {
            body_col.height(Length::Fill).width(Length::Fill).into()
        };

        let root: Element<'_, Message> = container(column![toolbar, body].spacing(4).padding(6))
            .width(Length::Fill)
            .height(Length::Fill)
            .style(move |_| theme::root_bg(mode))
            .into();

        let root_with_ctx: Element<'_, Message> = if let Some(cm) = self.context_menu {
            stack![
                root,
                mouse_area(Space::new().width(Length::Fill).height(Length::Fill))
                    .on_press(Message::CloseMenu)
                    .on_right_press(Message::CloseMenu),
                self.view_context_menu(cm),
            ]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
        } else {
            root
        };

        let root_with_palette: Element<'_, Message> = if self.command_palette_open {
            stack![
                root_with_ctx,
                mouse_area(Space::new().width(Length::Fill).height(Length::Fill))
                    .on_press(Message::CloseCommandPalette)
                    .on_right_press(Message::CloseCommandPalette),
                self.view_command_palette(),
            ]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
        } else {
            root_with_ctx
        };

        let root_with_integrity: Element<'_, Message> =
            if let Some(checklist) = &self.integrity_checklist {
                stack![
                    root_with_palette,
                    mouse_area(Space::new().width(Length::Fill).height(Length::Fill))
                        .on_press(Message::IntegrityDismiss)
                        .on_right_press(Message::IntegrityDismiss),
                    self.view_integrity_checklist(checklist),
                ]
                .width(Length::Fill)
                .height(Length::Fill)
                .into()
            } else {
                root_with_palette
            };

        let root_with_schema_mgr: Element<'_, Message> = if self.schema_manager_open {
            stack![
                root_with_integrity,
                mouse_area(Space::new().width(Length::Fill).height(Length::Fill))
                    .on_press(Message::CloseSchemaManager)
                    .on_right_press(Message::CloseSchemaManager),
                self.view_schema_manager(),
            ]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
        } else {
            root_with_integrity
        };

        if self.settings_open {
            stack![
                root_with_schema_mgr,
                mouse_area(Space::new().width(Length::Fill).height(Length::Fill))
                    .on_press(Message::CloseSettings)
                    .on_right_press(Message::CloseSettings),
                self.view_settings_modal(),
            ]
            .width(Length::Fill)
            .height(Length::Fill)
            .into()
        } else {
            root_with_schema_mgr
        }
    }

    fn view_toolbar(&self) -> Element<'_, Message> {
        let mode = self.theme_mode;
        let menu_btn = |label: &'static str, target: TopMenu, width: f32| {
            let open = self.open_menu == Some(target);
            button(text(label).size(12).align_x(Alignment::Center))
                .padding([4, 8])
                .width(Length::Fixed(width))
                .style(move |_, s| theme::menu_trigger_button(mode, open, s))
                .on_press(Message::ToggleMenu(target))
        };

        let menu_triggers = row![
            menu_btn("File", TopMenu::File, 50.0),
            menu_btn("Edit", TopMenu::Edit, 50.0),
            menu_btn("View", TopMenu::View, 54.0),
            menu_btn("Tools", TopMenu::Tools, 58.0),
        ]
        .spacing(4)
        .align_y(Alignment::Center);

        let diff_btn = if self.diff.is_some() {
            button(text("Close Diff").size(12))
                .padding([4, 8])
                .style(move |_, s| theme::pill_button(mode, true, s))
                .on_press(Message::MenuInvoke(Box::new(Message::CloseDiff)))
        } else {
            button(text("Diff").size(12))
                .padding([4, 8])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::MenuInvoke(Box::new(Message::RequestDiffDialog)))
        };

        let can_save = !self.doc.read_only() && (self.doc.is_dirty() || self.doc.path().is_none());
        let mut save_btn = button(text("Save").size(12))
            .padding([4, 8])
            .style(move |_, s| theme::pill_button(mode, can_save, s));
        if can_save {
            save_btn = save_btn.on_press(Message::MenuInvoke(Box::new(Message::Save)));
        }

        let mut quick_actions = row![
            with_tooltip(
                mode,
                button(text("New").size(12))
                    .padding([4, 8])
                    .style(move |_, s| theme::pill_button(mode, false, s))
                    .on_press(Message::MenuInvoke(Box::new(Message::NewFile))),
                "Create a new empty file in a new tab",
                tooltip::Position::Bottom,
            ),
            button(text("Find").size(12))
                .padding([4, 8])
                .style(move |_, s| {
                    theme::pill_button(mode, self.active_bar == ActiveBar::Search, s)
                })
                .on_press(Message::MenuInvoke(Box::new(Message::ToggleBar(
                    ActiveBar::Search,
                )))),
            with_tooltip(
                mode,
                button(text("<").size(12))
                    .padding([4, 7])
                    .style(move |_, s| theme::pill_button(mode, false, s))
                    .on_press_maybe((!self.nav_back.is_empty()).then_some(Message::NavigateBack)),
                format!("Navigate Back ({} / Alt+Left)", shortcut_label("[")),
                tooltip::Position::Bottom,
            ),
            with_tooltip(
                mode,
                button(text(">").size(12))
                    .padding([4, 7])
                    .style(move |_, s| theme::pill_button(mode, false, s))
                    .on_press_maybe(
                        (!self.nav_forward.is_empty()).then_some(Message::NavigateForward),
                    ),
                format!("Navigate Forward ({} / Alt+Right)", shortcut_label("]")),
                tooltip::Position::Bottom,
            ),
            button(text("Go To").size(12))
                .padding([4, 8])
                .style(move |_, s| {
                    theme::pill_button(mode, self.active_bar == ActiveBar::GoTo, s)
                })
                .on_press(Message::MenuInvoke(Box::new(Message::ToggleBar(
                    ActiveBar::GoTo,
                )))),
            with_tooltip(
                mode,
                button(text(shortcut_label("K")).size(11))
                    .padding([4, 7])
                    .style(move |_, s| theme::pill_button(mode, self.command_palette_open, s))
                    .on_press(Message::ToggleCommandPalette),
                "Open Command Palette & Anomaly Quick-Switcher",
                tooltip::Position::Bottom,
            ),
            diff_btn,
            save_btn,
        ]
        .spacing(4)
        .align_y(Alignment::Center);
        if self.watch_mode {
            quick_actions = quick_actions.push(with_tooltip(
                mode,
                button(text("Watch").size(11))
                    .padding([4, 7])
                    .style(move |_, s| theme::accent_button(mode, s))
                    .on_press(Message::MenuInvoke(Box::new(Message::ToggleWatchMode))),
                "Watch Mode active — auto-reloading on disk changes (click to stop)",
                tooltip::Position::Bottom,
            ));
        }

        let bpr_picker = pick_list(
            RowWidthChoice::ALL,
            Some(RowWidthChoice::from_bytes_per_row(
                self.grid_config.bytes_per_row,
            )),
            |choice| Message::SetBytesPerRow(choice.as_usize()),
        )
        .width(Length::Fixed(64.0))
        .padding([3, 7])
        .text_size(12)
        .on_open(Message::CloseMenu)
        .style(move |_, s| theme::pick_list_style(mode, s))
        .menu_style(move |_| theme::pick_list_menu_style(mode));

        let offset_picker = pick_list(
            OffsetBaseChoice::ALL,
            Some(if self.grid_config.decimal_offsets {
                OffsetBaseChoice::Dec
            } else {
                OffsetBaseChoice::Hex
            }),
            |choice| Message::SetOffsetBase(choice == OffsetBaseChoice::Dec),
        )
        .width(Length::Fixed(64.0))
        .padding([3, 7])
        .text_size(12)
        .on_open(Message::CloseMenu)
        .style(move |_, s| theme::pick_list_style(mode, s))
        .menu_style(move |_| theme::pick_list_menu_style(mode));

        let mode_picker = pick_list(
            EditModeChoice::ALL,
            Some(EditModeChoice::from_edit_mode(self.edit_mode)),
            |choice| Message::SetEditMode(choice.as_edit_mode()),
        )
        .width(Length::Fixed(66.0))
        .padding([3, 7])
        .text_size(12)
        .on_open(Message::CloseMenu)
        .style(move |_, s| theme::pick_list_style(mode, s))
        .menu_style(move |_| theme::pick_list_menu_style(mode));

        let theme_picker = pick_list(THEME_MODES, Some(mode), Message::SetTheme)
            .width(Length::Fixed(92.0))
            .padding([3, 7])
            .text_size(12)
            .on_open(Message::CloseMenu)
            .style(move |_, s| theme::pick_list_style(mode, s))
            .menu_style(move |_| theme::pick_list_menu_style(mode));

        let selectors = row![bpr_picker, offset_picker, mode_picker, theme_picker]
            .spacing(6)
            .align_y(Alignment::Center);

        let bar_row = row![
            menu_triggers,
            container(rule::vertical(1).style(move |_| theme::divider_rule(mode)))
                .height(Length::Fixed(18.0)),
            quick_actions,
            Space::new().width(Length::Fill),
            selectors,
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        container(bar_row)
            .padding([4, 6])
            .width(Length::Fill)
            .style(move |_| theme::toolbar_panel(mode))
            .into()
    }

    fn view_menu_popover(&self, menu: TopMenu) -> Element<'_, Message> {
        let mode = self.theme_mode;
        let active_idx = self.active_tab_index();
        let can_save = !self.doc.read_only() && (self.doc.is_dirty() || self.doc.path().is_none());
        let writable = !self.doc.read_only();
        let can_export_patch = self.diff.is_some() || self.doc.is_dirty();

        let mut items: Vec<Element<'_, Message>> = Vec::new();
        match menu {
            TopMenu::File => {
                items.push(menu_item(
                    mode,
                    "New File",
                    Some(shortcut_label("N")),
                    false,
                    Some(Message::NewFile),
                ));
                items.push(menu_item(
                    mode,
                    "Open...",
                    Some(shortcut_label("O")),
                    false,
                    Some(Message::RequestOpenDialog),
                ));
                items.push(menu_item(
                    mode,
                    "Open in New Tab...",
                    Some(shortcut_label("T")),
                    false,
                    Some(Message::RequestNewTabDialog),
                ));
                items.push(menu_item(
                    mode,
                    "Close Tab",
                    Some(shortcut_label("W")),
                    false,
                    (self.tab_count() > 1).then_some(Message::RequestCloseTab(active_idx)),
                ));
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Save",
                    Some(shortcut_label("S")),
                    false,
                    can_save.then_some(Message::Save),
                ));
                items.push(menu_item(
                    mode,
                    "Save As...",
                    Some(shortcut_label("Shift+S")),
                    false,
                    Some(Message::RequestSaveAs),
                ));
                items.push(menu_item(
                    mode,
                    "Revert to Saved...",
                    None,
                    false,
                    self.doc.is_dirty().then_some(Message::RequestRevertToSaved),
                ));
                items.push(menu_item(
                    mode,
                    "Save Selection As...",
                    None,
                    false,
                    self.selection.map(|_| Message::RequestSaveSelection),
                ));
                items.push(menu_item(
                    mode,
                    "Export Hex Dump...",
                    None,
                    false,
                    (!self.doc.is_empty()).then_some(Message::RequestExportHexDump),
                ));
                items.push(menu_item(
                    mode,
                    "Open Selection in New Tab",
                    None,
                    false,
                    self.selection.map(|_| Message::OpenSelectionInTab),
                ));
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Open Workspace...",
                    None,
                    false,
                    Some(Message::RequestOpenWorkspace),
                ));
                items.push(menu_item(
                    mode,
                    "Save Workspace...",
                    None,
                    false,
                    Some(Message::RequestSaveWorkspace),
                ));
                items.push(menu_divider(mode));
                items.push(with_tooltip(
                    mode,
                    menu_item(
                        mode,
                        "Watch File (Auto-Reload)",
                        None,
                        self.watch_mode,
                        self.doc.path().map(|_| Message::ToggleWatchMode),
                    ),
                    "Automatically reload when the backing file changes on disk and summarize what changed.",
                    tooltip::Position::Right,
                ));
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Settings...",
                    Some(shortcut_label(",")),
                    self.settings_open,
                    Some(Message::ToggleSettings),
                ));
                if !self.config.recent_files.is_empty() {
                    items.push(menu_divider(mode));
                    items.push(
                        container(
                            text("Recent Files")
                                .size(11)
                                .color(theme::muted_text_color(mode)),
                        )
                        .padding([2, 8])
                        .into(),
                    );
                    for path in self.config.recent_files.iter().take(6) {
                        let name = path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("file")
                            .to_owned();
                        items.push(menu_item(
                            mode,
                            truncate_chars(&name, 26),
                            None,
                            false,
                            Some(Message::OpenRecentFile(path.clone())),
                        ));
                    }
                }
            }
            TopMenu::Edit => {
                items.push(menu_item(
                    mode,
                    "Undo",
                    Some(shortcut_label("Z")),
                    false,
                    self.doc.can_undo().then_some(Message::Undo),
                ));
                items.push(menu_item(
                    mode,
                    "Redo",
                    Some(shortcut_label("Shift+Z")),
                    false,
                    self.doc.can_redo().then_some(Message::Redo),
                ));
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Paste",
                    Some(shortcut_label("V")),
                    false,
                    writable.then_some(Message::RequestPaste),
                ));
                let has_bytes = !self.doc.is_empty();
                items.push(menu_item(
                    mode,
                    "Copy as Hex",
                    Some(shortcut_label("C")),
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::SpacedHex)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as Raw Hex",
                    None,
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::RawHex)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as C Array",
                    None,
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::CArray)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as Rust Array",
                    None,
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::RustArray)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as ASCII",
                    None,
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::AsciiText)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as Python Bytes",
                    None,
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::PythonBytes)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as Go Slice",
                    None,
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::GoSlice)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as Base64",
                    None,
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::Base64)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as Intel HEX",
                    None,
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::IntelHex)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as S-Record",
                    None,
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::SRecord)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as Hex Dump",
                    None,
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::HexDump)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as Markdown Table",
                    None,
                    false,
                    has_bytes.then_some(Message::CopyAs(CopyFormat::MarkdownTable)),
                ));
                items.push(menu_item(
                    mode,
                    "Select Block / Range...",
                    Some(shortcut_label("E")),
                    self.active_bar == ActiveBar::SelectRange,
                    (!self.doc.is_empty()).then_some(Message::ToggleBar(ActiveBar::SelectRange)),
                ));
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Fill / Transform Bytes...",
                    Some(shortcut_label("Shift+T")),
                    self.active_bar == ActiveBar::Transform,
                    writable.then_some(Message::ToggleBar(ActiveBar::Transform)),
                ));
                items.push(menu_item(
                    mode,
                    "Insert File at Cursor...",
                    None,
                    false,
                    writable.then_some(Message::RequestInsertFile),
                ));
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Overwrite Mode",
                    None,
                    self.edit_mode == EditMode::Overwrite,
                    Some(Message::SetEditMode(EditMode::Overwrite)),
                ));
                items.push(menu_item(
                    mode,
                    "Insert Mode",
                    None,
                    self.edit_mode == EditMode::Insert,
                    Some(Message::SetEditMode(EditMode::Insert)),
                ));
            }
            TopMenu::View => {
                items.push(menu_item(
                    mode,
                    "Command Palette...",
                    Some(shortcut_label("K")),
                    self.command_palette_open,
                    Some(Message::ToggleCommandPalette),
                ));
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Navigate Back",
                    Some(shortcut_label("[")),
                    false,
                    (!self.nav_back.is_empty()).then_some(Message::NavigateBack),
                ));
                items.push(menu_item(
                    mode,
                    "Navigate Forward",
                    Some(shortcut_label("]")),
                    false,
                    (!self.nav_forward.is_empty()).then_some(Message::NavigateForward),
                ));
                items.push(menu_item(
                    mode,
                    "Go to Offset / Range...",
                    Some(shortcut_label("G")),
                    self.active_bar == ActiveBar::GoTo,
                    Some(Message::ToggleBar(ActiveBar::GoTo)),
                ));
                items.push(menu_item(
                    mode,
                    "Find / Replace...",
                    Some(shortcut_label("F")),
                    self.active_bar == ActiveBar::Search,
                    Some(Message::ToggleBar(ActiveBar::Search)),
                ));
                items.push(menu_item(
                    mode,
                    "Bookmarks...",
                    Some(shortcut_label("B")),
                    self.active_bar == ActiveBar::Bookmarks,
                    Some(Message::ToggleBar(ActiveBar::Bookmarks)),
                ));
                items.push(menu_item(
                    mode,
                    "Split View",
                    None,
                    self.split.is_some(),
                    (self.diff.is_none()).then_some(Message::ToggleSplitView),
                ));
                items.push(menu_divider(mode));
                for enc in TextEncoding::ALL {
                    items.push(menu_item(
                        mode,
                        format!("Text: {}", enc.label()),
                        None,
                        self.grid_config.text_encoding == *enc,
                        Some(Message::SetTextEncoding(*enc)),
                    ));
                }
                items.push(menu_divider(mode));
                for bpr in [8usize, 16, 32] {
                    items.push(menu_item(
                        mode,
                        format!("{bpr} Bytes per Row"),
                        None,
                        self.grid_config.bytes_per_row == bpr,
                        Some(Message::SetBytesPerRow(bpr)),
                    ));
                }
                items.push(menu_divider(mode));
                for grp in [1usize, 2, 4, 8] {
                    let label = if grp == 1 {
                        "Group: 1 Byte".to_owned()
                    } else {
                        format!("Group: {grp} Bytes")
                    };
                    items.push(menu_item(
                        mode,
                        label,
                        None,
                        self.grid_config.effective_byte_group() == grp,
                        Some(Message::SetByteGroup(grp)),
                    ));
                }
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Set Base Address...",
                    None,
                    self.active_bar == ActiveBar::BaseAddress,
                    Some(Message::ToggleBar(ActiveBar::BaseAddress)),
                ));
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Hexadecimal Offsets",
                    None,
                    !self.grid_config.decimal_offsets,
                    Some(Message::SetOffsetBase(false)),
                ));
                items.push(menu_item(
                    mode,
                    "Decimal Offsets",
                    None,
                    self.grid_config.decimal_offsets,
                    Some(Message::SetOffsetBase(true)),
                ));
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Little-Endian Inspector",
                    None,
                    self.endianness == Endianness::Little,
                    (self.endianness != Endianness::Little).then_some(Message::ToggleEndianness),
                ));
                items.push(menu_item(
                    mode,
                    "Big-Endian Inspector",
                    None,
                    self.endianness == Endianness::Big,
                    (self.endianness != Endianness::Big).then_some(Message::ToggleEndianness),
                ));
                items.push(menu_divider(mode));
                for tm in THEME_MODES {
                    items.push(menu_item(
                        mode,
                        format!("Theme: {}", tm.label()),
                        None,
                        self.theme_mode == tm,
                        Some(Message::SetTheme(tm)),
                    ));
                }
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Zoom In Hex Grid",
                    Some(shortcut_label("=")),
                    false,
                    (self.config.font_size != HexFontSize::Large).then_some(Message::ZoomIn),
                ));
                items.push(menu_item(
                    mode,
                    "Zoom Out Hex Grid",
                    Some(shortcut_label("-")),
                    false,
                    (self.config.font_size != HexFontSize::Normal).then_some(Message::ZoomOut),
                ));
                items.push(menu_item(
                    mode,
                    "Reset Zoom (100%)",
                    Some(shortcut_label("0")),
                    self.config.font_size == HexFontSize::Normal,
                    (self.config.font_size != HexFontSize::Normal).then_some(Message::ZoomReset),
                ));
            }
            TopMenu::Tools => {
                if self.diff.is_some() {
                    items.push(menu_item(
                        mode,
                        "Close Binary Diff",
                        None,
                        true,
                        Some(Message::CloseDiff),
                    ));
                } else {
                    items.push(menu_item(
                        mode,
                        "Compare with File (Diff)...",
                        None,
                        false,
                        Some(Message::RequestDiffDialog),
                    ));
                }
                items.push(menu_item(
                    mode,
                    "Diff Unsaved Edits",
                    None,
                    self.diff.as_ref().is_some_and(|d| d.is_unsaved_diff),
                    (self.doc.is_dirty() && self.diff.is_none())
                        .then_some(Message::OpenUnsavedDiff),
                ));
                if self.tab_count() > 1 {
                    let active_idx = self.active_tab_index();
                    items.push(menu_divider(mode));
                    for idx in (0..self.tab_count()).filter(|&i| i != active_idx).take(8) {
                        if let Some(tab) = self.tab_snapshot_at(idx) {
                            let dirty = if tab.doc.is_dirty() { " *" } else { "" };
                            items.push(menu_item(
                                mode,
                                format!(
                                    "Compare with Tab #{}: {}{}",
                                    idx + 1,
                                    tab_label(&tab.doc, tab.tab_title.as_deref()),
                                    dirty
                                ),
                                None,
                                false,
                                Some(Message::DiffWithTab(idx)),
                            ));
                        }
                    }
                }
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Extract Strings...",
                    None,
                    self.active_bar == ActiveBar::Strings,
                    Some(Message::ToggleBar(ActiveBar::Strings)),
                ));
                items.push(menu_item(
                    mode,
                    "Custom CRC Calculator...",
                    None,
                    self.active_bar == ActiveBar::CustomCrc,
                    Some(Message::ToggleBar(ActiveBar::CustomCrc)),
                ));
                items.push(with_tooltip(
                    mode,
                    menu_item(
                        mode,
                        "Check / Repair Integrity...",
                        None,
                        self.integrity_checklist.is_some(),
                        Some(Message::RunIntegrityCheck),
                    ),
                    "Scan for broken PNG CRCs, PE/TAR/schema checksums, and WAV RIFF sizes and repair in one undoable step.",
                    tooltip::Position::Right,
                ));
                let file_stats_active = self.file_stats_requested && self.selection.is_none();
                items.push(menu_item(
                    mode,
                    "File Stats & Histogram",
                    None,
                    file_stats_active,
                    Some(if file_stats_active {
                        Message::ClearFileStats
                    } else {
                        Message::ComputeFileStats
                    }),
                ));
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Patch Bar (Export / Apply)...",
                    None,
                    self.active_bar == ActiveBar::Patch,
                    Some(Message::ToggleBar(ActiveBar::Patch)),
                ));
                items.push(menu_item(
                    mode,
                    "Split / Concatenate Files...",
                    None,
                    self.active_bar == ActiveBar::FileTools,
                    Some(Message::ToggleBar(ActiveBar::FileTools)),
                ));
                items.push(with_tooltip(
                    mode,
                    menu_item(
                        mode,
                        "Apply Patch File...",
                        None,
                        false,
                        writable.then_some(Message::RequestImportPatch),
                    ),
                    "Apply a saved .bps, .ips, or .hexpatch file onto the current document as a single undoable edit.",
                    tooltip::Position::Right,
                ));
                items.push(with_tooltip(
                    mode,
                    menu_item(
                        mode,
                        "Export BPS Patch (Recommended)...",
                        None,
                        false,
                        can_export_patch.then_some(Message::RequestExportPatch(PatchFormat::Bps)),
                    ),
                    PatchFormat::Bps.description(),
                    tooltip::Position::Right,
                ));
                items.push(with_tooltip(
                    mode,
                    menu_item(
                        mode,
                        "Export IPS Patch (Legacy <=16M)...",
                        None,
                        false,
                        can_export_patch.then_some(Message::RequestExportPatch(PatchFormat::Ips)),
                    ),
                    PatchFormat::Ips.description(),
                    tooltip::Position::Right,
                ));
                items.push(with_tooltip(
                    mode,
                    menu_item(
                        mode,
                        "Export Hex Text Patch (.hexpatch)...",
                        None,
                        false,
                        can_export_patch
                            .then_some(Message::RequestExportPatch(PatchFormat::UnifiedHex)),
                    ),
                    PatchFormat::UnifiedHex.description(),
                    tooltip::Position::Right,
                ));
                items.push(menu_divider(mode));
                items.push(with_tooltip(
                    mode,
                    menu_item(
                        mode,
                        "Manage User Schemas (Auto-Detect)...",
                        None,
                        self.schema_manager_open,
                        Some(Message::OpenSchemaManager),
                    ),
                    "Install, remove, inspect, or generate auto-detect .toml schemas in your user schemas directory.",
                    tooltip::Position::Right,
                ));
                items.push(with_tooltip(
                    mode,
                    menu_item(
                        mode,
                        "Install Schema for Auto-Detect (.toml)...",
                        None,
                        false,
                        Some(Message::RequestInstallSchema),
                    ),
                    "Validate and copy a .toml schema into your persistent user schemas folder for automatic format detection.",
                    tooltip::Position::Right,
                ));
                items.push(with_tooltip(
                    mode,
                    menu_item(
                        mode,
                        "Import Kaitai Schema (.ksy)...",
                        None,
                        false,
                        Some(Message::RequestImportKsy),
                    ),
                    "Convert an offline Kaitai Struct (.ksy) specification into a Nybble .toml schema and install it.",
                    tooltip::Position::Right,
                ));
                items.push(menu_item(
                    mode,
                    "Create Starter Schema from Current File",
                    None,
                    false,
                    Some(Message::CreateStarterSchemaFromFile),
                ));
                items.push(menu_item(
                    mode,
                    "Load Custom Schema (.toml)...",
                    None,
                    self.explicit_schema.is_some(),
                    Some(Message::RequestSchemaDialog),
                ));
                items.push(menu_item(
                    mode,
                    "Reload User Schemas",
                    None,
                    false,
                    Some(Message::ReloadSchemas),
                ));
                items.push(menu_item(
                    mode,
                    "Reset Parser to Auto",
                    None,
                    false,
                    (self.explicit_schema.is_some() || self.explicit_format.is_some())
                        .then_some(Message::ClearExplicitSchema),
                ));
                let has_export = !self.parsed.roots.is_empty() || self.explicit_schema.is_some();
                items.push(menu_divider(mode));
                items.push(menu_item(
                    mode,
                    "Export Layout as C Struct (.h)...",
                    None,
                    false,
                    has_export.then_some(Message::RequestExportLayout(LayoutExportFormat::CStruct)),
                ));
                items.push(menu_item(
                    mode,
                    "Export Layout as Rust #[repr(C)] (.rs)...",
                    None,
                    false,
                    has_export
                        .then_some(Message::RequestExportLayout(LayoutExportFormat::RustStruct)),
                ));
                items.push(menu_item(
                    mode,
                    "Export Layout as CSV (.csv)...",
                    None,
                    false,
                    has_export.then_some(Message::RequestExportLayout(LayoutExportFormat::Csv)),
                ));
            }
        }

        let popover = opaque(
            container(column(items).spacing(2))
                .width(Length::Fixed(286.0))
                .padding(5)
                .style(move |_| theme::menu_popover(mode)),
        );

        container(popover)
            .padding(Padding {
                top: 0.0,
                right: 0.0,
                bottom: 0.0,
                left: menu.anchor_left(),
            })
            .into()
    }

    fn view_context_menu(&self, cm: ContextMenuState) -> Element<'_, Message> {
        let mode = self.theme_mode;
        let writable = !self.doc.read_only();
        let mut items: Vec<Element<'_, Message>> = Vec::new();
        let mut est_rows = 0usize;
        let mut est_dividers = 0usize;

        match cm.target {
            ContextMenuTarget::Primary { offset, pane } => {
                let header_label = if let Some((a, b)) = self.selection {
                    let s = a.min(b);
                    let e = a.max(b);
                    let len = e.saturating_sub(s).saturating_add(1);
                    format!("Selection: 0x{s:X}..0x{e:X} ({len} B)")
                } else if let Some(b) = self
                    .doc
                    .read_vec(offset, 1)
                    .ok()
                    .and_then(|v| v.first().copied())
                {
                    format!("Byte @ 0x{offset:X} (0x{b:02X})")
                } else {
                    "Empty document".to_owned()
                };
                items.push(
                    container(
                        text(header_label)
                            .size(11)
                            .color(theme::muted_text_color(mode)),
                    )
                    .padding([2, 8])
                    .into(),
                );
                est_rows += 1;

                items.push(menu_divider(mode));
                est_dividers += 1;
                items.push(menu_item(
                    mode,
                    "Copy Hex",
                    Some(shortcut_label("C")),
                    false,
                    (!self.doc.is_empty()).then_some(Message::CopyAs(CopyFormat::SpacedHex)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy Raw Hex",
                    None,
                    false,
                    (!self.doc.is_empty()).then_some(Message::CopyAs(CopyFormat::RawHex)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy ASCII Text",
                    None,
                    false,
                    (!self.doc.is_empty()).then_some(Message::CopyAs(CopyFormat::AsciiText)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy as C Array",
                    None,
                    false,
                    (!self.doc.is_empty()).then_some(Message::CopyAs(CopyFormat::CArray)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy Hex Dump",
                    None,
                    false,
                    (!self.doc.is_empty()).then_some(Message::CopyAs(CopyFormat::HexDump)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy Markdown Table",
                    None,
                    false,
                    (!self.doc.is_empty()).then_some(Message::CopyAs(CopyFormat::MarkdownTable)),
                ));
                let display_off = self.base_address.wrapping_add(offset);
                items.push(menu_item(
                    mode,
                    format!("Copy Offset (0x{display_off:X})"),
                    None,
                    false,
                    Some(Message::CopyOffset(display_off)),
                ));
                est_rows += 7;

                let ptr_anchor = self.selection.map(|(a, b)| a.min(b)).unwrap_or(offset);
                for width in [PointerWidth::U32, PointerWidth::U64] {
                    if let Some(raw) = self.read_pointer_value(ptr_anchor, width)
                        && let Ok((target, _)) = self.resolve_pointer_target(raw)
                    {
                        items.push(menu_item(
                            mode,
                            format!(
                                "Follow {} Pointer (0x{raw:X} -> 0x{target:X})",
                                width.label()
                            ),
                            None,
                            false,
                            Some(Message::FollowPointer {
                                offset: ptr_anchor,
                                width,
                            }),
                        ));
                        est_rows += 1;
                    }
                }

                items.push(menu_divider(mode));
                est_dividers += 1;
                items.push(menu_item(
                    mode,
                    "Paste (Smart)",
                    Some(shortcut_label("V")),
                    false,
                    writable.then_some(Message::RequestPaste),
                ));
                est_rows += 1;
                let inspect_off = if self.selection.is_some() {
                    self.cursor
                } else {
                    offset
                };
                let effective_pane = if self.grid_config.show_text_column {
                    pane
                } else {
                    ActivePane::Hex
                };
                if self.diff.is_none()
                    && inspect_off < self.doc.len()
                    && let Ok(bvec) = self.doc.read_vec(inspect_off, 1)
                    && let Some(&b) = bvec.first()
                {
                    let (field, seed) =
                        if effective_pane == ActivePane::Ascii && (0x20..=0x7E).contains(&b) {
                            (InspectorField::Utf8, (b as char).to_string())
                        } else {
                            (InspectorField::U8, format!("0x{b:02X}"))
                        };
                    items.push(menu_item(
                        mode,
                        "Edit Byte in Inspector...",
                        None,
                        false,
                        writable.then_some(Message::BeginInspectorEdit(field, seed)),
                    ));
                    est_rows += 1;
                }
                items.push(menu_item(
                    mode,
                    "Fill / Transform Bytes...",
                    Some(shortcut_label("Shift+T")),
                    false,
                    writable.then_some(Message::OpenBar(ActiveBar::Transform)),
                ));
                let zero_label = if self.selection.is_some() {
                    "Zero Selected Bytes (0x00)"
                } else {
                    "Zero Byte (0x00)"
                };
                items.push(menu_item(
                    mode,
                    zero_label,
                    None,
                    false,
                    (writable && !self.doc.is_empty()).then_some(Message::ZeroSelectionOrCursor),
                ));
                items.push(menu_item(
                    mode,
                    "Delete Selected Bytes",
                    None,
                    false,
                    (writable && self.selection.is_some()).then_some(Message::DeleteSelection),
                ));
                items.push(menu_item(
                    mode,
                    "Insert File Here...",
                    None,
                    false,
                    writable.then_some(Message::RequestInsertFile),
                ));
                est_rows += 4;

                items.push(menu_divider(mode));
                est_dividers += 1;
                items.push(menu_item(
                    mode,
                    "Add Bookmark Here...",
                    Some(shortcut_label("B")),
                    false,
                    (!self.doc.is_empty()).then_some(Message::OpenBar(ActiveBar::Bookmarks)),
                ));
                items.push(menu_item(
                    mode,
                    "Search for Selected Bytes",
                    None,
                    false,
                    (!self.doc.is_empty()).then_some(Message::SearchSelectedBytes),
                ));
                items.push(menu_item(
                    mode,
                    "Save Selection to File...",
                    None,
                    false,
                    self.selection.map(|_| Message::RequestSaveSelection),
                ));
                items.push(menu_item(
                    mode,
                    "Open Selection in New Tab",
                    None,
                    false,
                    self.selection.map(|_| Message::OpenSelectionInTab),
                ));
                items.push(menu_item(
                    mode,
                    "Select Block / Range...",
                    Some(shortcut_label("E")),
                    false,
                    (!self.doc.is_empty()).then_some(Message::OpenBar(ActiveBar::SelectRange)),
                ));
                items.push(menu_item(
                    mode,
                    "Select All",
                    None,
                    false,
                    (!self.doc.is_empty()).then_some(Message::SelectAll),
                ));
                est_rows += 6;

                if self.tab_count() > 1 {
                    let active_idx = self.active_tab_index();
                    items.push(menu_divider(mode));
                    est_dividers += 1;
                    for idx in (0..self.tab_count()).filter(|&i| i != active_idx).take(3) {
                        if let Some(tab) = self.tab_snapshot_at(idx) {
                            let dirty = if tab.doc.is_dirty() { " *" } else { "" };
                            items.push(menu_item(
                                mode,
                                format!(
                                    "Compare with Tab #{}: {}{}",
                                    idx + 1,
                                    tab_label(&tab.doc, tab.tab_title.as_deref()),
                                    dirty
                                ),
                                None,
                                false,
                                Some(Message::DiffWithTab(idx)),
                            ));
                            est_rows += 1;
                        }
                    }
                }
            }
            ContextMenuTarget::DiffRight { offset } => {
                items.push(
                    container(
                        text(format!("Right Diff @ 0x{offset:X}"))
                            .size(11)
                            .color(theme::muted_text_color(mode)),
                    )
                    .padding([2, 8])
                    .into(),
                );
                items.push(menu_divider(mode));
                let has_right = self.diff.as_ref().is_some_and(|d| !d.right_doc.is_empty());
                items.push(menu_item(
                    mode,
                    "Copy Hex (Right)",
                    None,
                    false,
                    has_right.then_some(Message::CopyDiffRight(CopyFormat::SpacedHex)),
                ));
                items.push(menu_item(
                    mode,
                    "Copy ASCII (Right)",
                    None,
                    false,
                    has_right.then_some(Message::CopyDiffRight(CopyFormat::AsciiText)),
                ));
                items.push(menu_item(
                    mode,
                    format!("Copy Offset (0x{offset:X})"),
                    None,
                    false,
                    Some(Message::CopyOffset(offset)),
                ));
                est_rows += 4;
                est_dividers += 1;

                if let Some(diff) = &self.diff
                    && let Some(res) = &diff.result
                    && let Some(hunk_idx) = res.hunks.iter().position(|h| {
                        if h.right_len > 0 {
                            offset >= h.right_offset
                                && offset < h.right_offset.saturating_add(h.right_len)
                        } else {
                            offset == h.right_offset
                        }
                    })
                {
                    items.push(menu_divider(mode));
                    est_dividers += 1;
                    items.push(menu_item(
                        mode,
                        format!("Merge Hunk #{} -> Left", hunk_idx + 1),
                        None,
                        false,
                        writable.then_some(Message::DiffMergeHunkToLeft(hunk_idx)),
                    ));
                    est_rows += 1;
                }
            }
        }

        let menu_w = 252.0f32;
        let est_h = (est_rows as f32) * 26.0 + (est_dividers as f32) * 8.0 + 14.0;
        let max_left = (self.window_size.width - menu_w - 8.0).max(4.0);
        let max_top = (self.window_size.height - est_h - 8.0).max(4.0);
        let left = cm.position.x.clamp(4.0, max_left);
        let top = cm.position.y.clamp(4.0, max_top);

        let popover = opaque(
            container(column(items).spacing(2))
                .width(Length::Fixed(menu_w))
                .padding(5)
                .style(move |_| theme::menu_popover(mode)),
        );

        container(popover)
            .padding(Padding {
                top,
                right: 0.0,
                bottom: 0.0,
                left,
            })
            .into()
    }

    fn view_integrity_checklist(&self, state: &IntegrityChecklistState) -> Element<'_, Message> {
        let mode = self.theme_mode;
        let is_save = !matches!(state.target, IntegrityChecklistTarget::ManualOnly);
        let selected_count = state.selected.iter().filter(|&&v| v).count();
        let total = state.issues.len();
        let writable = !self.doc.read_only();

        let title_str = if is_save {
            "Pre-Save Integrity Repair Checklist"
        } else {
            "Integrity Check & Repair Checklist"
        };
        let mut header_row = row![
            text(title_str).size(14),
            Space::new().width(Length::Fill),
            text(format!("{selected_count}/{total} selected"))
                .size(11)
                .color(theme::muted_text_color(mode)),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if total > 1 {
            header_row = header_row
                .push(
                    button(text("All").size(11))
                        .padding([2, 7])
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::IntegritySelectAll(true)),
                )
                .push(
                    button(text("None").size(11))
                        .padding([2, 7])
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::IntegritySelectAll(false)),
                );
        }

        let subtitle = text(if is_save {
            "The modified buffer contains stale checksums, CRCs, or header sizes. Repair selected items before writing to disk?"
        } else {
            "Select broken checksums, CRCs, or header sizes below to repair in a single undoable step."
        })
        .size(11)
        .color(theme::muted_text_color(mode));

        let mut list_col = column![].spacing(4);
        for (idx, issue) in state.issues.iter().enumerate() {
            let checked = state.selected.get(idx).copied().unwrap_or(false);
            let check_lbl = if checked { "[x]" } else { "[ ]" };
            let item_row = row![
                button(text(check_lbl).size(12))
                    .padding([2, 6])
                    .style(move |_, s| theme::pill_button(mode, checked, s))
                    .on_press(Message::IntegrityToggleItem(idx)),
                column![
                    text(truncate_chars(&issue.label, 44)).size(12),
                    text(format!(
                        "0x{:X} ({} B) — {}",
                        issue.offset,
                        issue.expected_bytes.len(),
                        truncate_chars(&issue.detail, 46)
                    ))
                    .size(11)
                    .color(theme::muted_text_color(mode)),
                ]
                .spacing(1)
                .width(Length::Fill),
                button(text("Jump").size(11))
                    .padding([2, 7])
                    .style(move |_, s| theme::subtle_button(mode, false, s))
                    .on_press(Message::IntegrityJumpToIssue(idx)),
            ]
            .spacing(8)
            .align_y(Alignment::Center);

            list_col = list_col.push(
                container(item_row)
                    .width(Length::Fill)
                    .padding([4, 6])
                    .style(move |_| theme::toolbar_panel(mode)),
            );
        }

        let list_body = container(scrollable(list_col).height(Length::Shrink))
            .max_height(240.0)
            .width(Length::Fill);

        let repair_label = if is_save {
            format!("Repair {selected_count} & Save")
        } else {
            format!("Repair {selected_count} Selected")
        };
        let mut repair_btn = button(text(repair_label).size(12))
            .padding([5, 10])
            .style(move |_, s| theme::accent_button(mode, s));
        if writable && selected_count > 0 {
            repair_btn = repair_btn.on_press(Message::IntegrityRepairAndContinue);
        }

        let mut footer_row = row![Space::new().width(Length::Fill), repair_btn]
            .spacing(6)
            .align_y(Alignment::Center);
        if is_save {
            footer_row = footer_row.push(
                button(text("Save Without Repair").size(12))
                    .padding([5, 10])
                    .style(move |_, s| theme::pill_button(mode, false, s))
                    .on_press(Message::IntegritySaveAnyway),
            );
        }
        footer_row = footer_row.push(
            button(text(if is_save { "Cancel" } else { "Close" }).size(12))
                .padding([5, 10])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::IntegrityDismiss),
        );

        let modal_w = (self.window_size.width - 24.0).clamp(340.0, 620.0);
        let card = opaque(
            container(
                column![
                    header_row,
                    subtitle,
                    menu_divider(mode),
                    list_body,
                    menu_divider(mode),
                    footer_row,
                ]
                .spacing(6),
            )
            .width(Length::Fixed(modal_w))
            .padding(10)
            .style(move |_| theme::menu_popover(mode)),
        );

        let left = ((self.window_size.width - modal_w) * 0.5).max(12.0);
        container(card)
            .padding(Padding {
                top: 56.0,
                right: 0.0,
                bottom: 0.0,
                left,
            })
            .into()
    }

    fn view_schema_manager(&self) -> Element<'_, Message> {
        let mode = self.theme_mode;
        let user_dir_txt = self
            .config_dir
            .as_deref()
            .map(|d| user_schemas_dir(d).to_string_lossy().into_owned())
            .unwrap_or_else(|| "(no user config directory)".to_owned());

        let header_row = row![
            text("User Schemas & Auto-Detect").size(14),
            Space::new().width(Length::Fill),
            button(text("Install .toml...").size(11))
                .padding([3, 8])
                .style(move |_, s| theme::accent_button(mode, s))
                .on_press(Message::RequestInstallSchema),
            button(text("Import .ksy...").size(11))
                .padding([3, 8])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::RequestImportKsy),
            button(text("Reload").size(11))
                .padding([3, 8])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::ReloadSchemas),
            button(text("Open Folder").size(11))
                .padding([3, 8])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::OpenSchemasFolder),
            button(text("Copy Path").size(11))
                .padding([3, 8])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::CopySchemasDirPath),
        ]
        .spacing(5)
        .align_y(Alignment::Center);

        let path_note = text(format!("Folder: {user_dir_txt}"))
            .size(11)
            .color(theme::muted_text_color(mode));

        let create_row = row![
            text_input(
                "Starter schema name (e.g. GameSave)",
                &self.schema_create_name,
            )
            .on_input(Message::SchemaCreateNameChanged)
            .on_submit(Message::CreateStarterSchemaFromFile)
            .width(Length::Fill)
            .size(12),
            with_tooltip(
                mode,
                button(text("Create from Current File").size(11))
                    .padding([4, 9])
                    .style(move |_, s| theme::pill_button(mode, false, s))
                    .on_press(Message::CreateStarterSchemaFromFile),
                "Seed a new auto-detect .toml schema using the active selection/header bytes and file extension.",
                tooltip::Position::Bottom,
            ),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let list_body: Element<'_, Message> = if self.installed_schemas.is_empty() {
            container(
                text("No user schemas installed yet. Click \"Install .toml...\" or \"Create from Current File\".")
                    .size(12)
                    .color(theme::muted_text_color(mode)),
            )
            .padding([10, 6])
            .into()
        } else {
            let mut list_col = column![].spacing(4);
            for entry in &self.installed_schemas {
                let is_active = self
                    .explicit_schema
                    .as_ref()
                    .is_some_and(|s| s.id == entry.id);
                let item_row = row![
                    column![
                        text(format!("{} ({})", entry.name, entry.id)).size(12),
                        text(truncate_chars(&entry.detect_summary, 58))
                            .size(11)
                            .color(theme::muted_text_color(mode)),
                    ]
                    .spacing(1)
                    .width(Length::Fill),
                    button(text(if is_active { "Applied" } else { "Apply" }).size(11))
                        .padding([2, 8])
                        .style(move |_, s| theme::pill_button(mode, is_active, s))
                        .on_press(Message::ApplyInstalledSchema(entry.id.clone())),
                    button(text("Remove").size(11))
                        .padding([2, 8])
                        .style(move |_, s| theme::subtle_button(mode, false, s))
                        .on_press(Message::RemoveInstalledSchema(entry.path.clone())),
                ]
                .spacing(6)
                .align_y(Alignment::Center);

                list_col = list_col.push(
                    container(item_row)
                        .width(Length::Fill)
                        .padding([4, 6])
                        .style(move |_| theme::toolbar_panel(mode)),
                );
            }
            container(scrollable(list_col).height(Length::Shrink))
                .max_height(220.0)
                .width(Length::Fill)
                .into()
        };

        let mut card_col = column![
            header_row,
            path_note,
            create_row,
            menu_divider(mode),
            list_body
        ]
        .spacing(6);

        if !self.last_ksy_warnings.is_empty() {
            let warn_summary = self
                .last_ksy_warnings
                .iter()
                .take(3)
                .map(|w| truncate_chars(w, 86))
                .collect::<Vec<_>>()
                .join(" | ");
            card_col = card_col.push(
                container(
                    text(format!(
                        ".ksy notes ({}): {warn_summary}",
                        self.last_ksy_warnings.len()
                    ))
                    .size(11),
                )
                .width(Length::Fill)
                .padding([4, 6])
                .style(move |_| theme::toolbar_panel(mode)),
            );
        }

        if !self.schema_load_errors.is_empty() {
            // The errors are about files in the user schema folder, named above.
            let user_dir = self.config_dir.as_deref().map(user_schemas_dir);
            let err_summary = self
                .schema_load_errors
                .iter()
                .take(2)
                .map(|e| match &user_dir {
                    Some(dir) => error_text_within(&without_schema_folder(e, dir), 86),
                    None => error_text_within(e, 86),
                })
                .collect::<Vec<_>>()
                .join(" | ");
            card_col = card_col.push(
                container(text(format!("Load error(s): {err_summary}")).size(11))
                    .width(Length::Fill)
                    .padding([4, 6])
                    .style(move |_| theme::banner_warning(mode)),
            );
        }

        card_col = card_col.push(menu_divider(mode)).push(
            row![
                text("Auto-detected on open. override_builtin = true runs before built-in parsers; a schema with a built-in schema's id replaces that built-in.")
                    .size(10)
                    .color(theme::muted_text_color(mode)),
                Space::new().width(Length::Fill),
                button(text("Close").size(12))
                    .padding([4, 10])
                    .style(move |_, s| theme::pill_button(mode, false, s))
                    .on_press(Message::CloseSchemaManager),
            ]
            .spacing(8)
            .align_y(Alignment::Center),
        );

        let modal_w = (self.window_size.width - 24.0).clamp(360.0, 640.0);
        let card = opaque(
            container(card_col)
                .width(Length::Fixed(modal_w))
                .padding(10)
                .style(move |_| theme::menu_popover(mode)),
        );

        let left = ((self.window_size.width - modal_w) * 0.5).max(12.0);
        container(card)
            .padding(Padding {
                top: 48.0,
                right: 0.0,
                bottom: 0.0,
                left,
            })
            .into()
    }

    fn view_settings_modal(&self) -> Element<'_, Message> {
        let mode = self.theme_mode;
        let muted = theme::muted_text_color(mode);
        let modal_w = (self.window_size.width - 24.0).clamp(380.0, 660.0);
        let body_max_h = (self.window_size.height - 160.0).max(240.0);

        let header_row = row![
            column![
                text("Settings & Preferences").size(15),
                text("Persisted display options, editing defaults, and memory/cache limits")
                    .size(11)
                    .color(muted),
            ]
            .spacing(2)
            .width(Length::Fill),
            text(shortcut_label(",")).size(11).color(muted),
            button(text("×").size(13))
                .padding([2, 8])
                .style(move |_, s| theme::subtle_button(mode, false, s))
                .on_press(Message::CloseSettings),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let mut theme_row = row![text("Theme").size(12).width(Length::Fixed(140.0))].spacing(6);
        for tm in THEME_MODES {
            let active = self.theme_mode == tm;
            theme_row = theme_row.push(
                button(text(tm.label()).size(11))
                    .padding([3, 9])
                    .style(move |_, s| theme::pill_button(mode, active, s))
                    .on_press(Message::SetTheme(tm)),
            );
        }

        let hex_case_row = row![
            text("Hex Letter Case").size(12).width(Length::Fixed(140.0)),
            button(text("UPPER (A-F)").size(11))
                .padding([3, 9])
                .style(move |_, s| theme::pill_button(mode, !self.config.lowercase_hex, s))
                .on_press(Message::SetLowercaseHex(false)),
            button(text("lower (a-f)").size(11))
                .padding([3, 9])
                .style(move |_, s| theme::pill_button(mode, self.config.lowercase_hex, s))
                .on_press(Message::SetLowercaseHex(true)),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let dim_nulls_row = row![
            text("Dim 0x00 Null Bytes")
                .size(12)
                .width(Length::Fixed(140.0)),
            button(
                text(if self.config.dim_null_bytes {
                    "On (Dimmed)"
                } else {
                    "Off (Normal)"
                })
                .size(11)
            )
            .padding([3, 10])
            .style(move |_, s| theme::pill_button(mode, self.config.dim_null_bytes, s))
            .on_press(Message::SetDimNullBytes(!self.config.dim_null_bytes)),
            text("Muted ink for 0x00 padding bytes")
                .size(11)
                .color(muted),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let tints_row = row![
            text("Structure Color Tints")
                .size(12)
                .width(Length::Fixed(140.0)),
            button(
                text(if self.config.show_structure_tints {
                    "On"
                } else {
                    "Off"
                })
                .size(11)
            )
            .padding([3, 10])
            .style(move |_, s| theme::pill_button(mode, self.config.show_structure_tints, s))
            .on_press(Message::SetShowStructureTints(
                !self.config.show_structure_tints
            )),
            text("Overlay parsed format & schema region tints")
                .size(11)
                .color(muted),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let text_col_row = row![
            text("Text Column").size(12).width(Length::Fixed(140.0)),
            button(
                text(if self.config.show_text_column {
                    "Shown"
                } else {
                    "Hidden"
                })
                .size(11)
            )
            .padding([3, 10])
            .style(move |_, s| theme::pill_button(mode, self.config.show_text_column, s))
            .on_press(Message::SetShowTextColumn(!self.config.show_text_column)),
            text("Hide ASCII/UTF-16/EBCDIC column for hex-only view")
                .size(11)
                .color(muted),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let mut bpr_row = row![text("Bytes per Row").size(12).width(Length::Fixed(140.0))]
            .spacing(6)
            .align_y(Alignment::Center);
        for bpr in [8usize, 16, 32] {
            let active = self.grid_config.bytes_per_row == bpr;
            bpr_row = bpr_row.push(
                button(text(format!("{bpr}")).size(11))
                    .padding([3, 10])
                    .style(move |_, s| theme::pill_button(mode, active, s))
                    .on_press(Message::SetBytesPerRow(bpr)),
            );
        }

        let mut grp_row = row![text("Byte Grouping").size(12).width(Length::Fixed(140.0))]
            .spacing(6)
            .align_y(Alignment::Center);
        for grp in [1usize, 2, 4, 8] {
            let active = self.grid_config.byte_group == grp;
            grp_row = grp_row.push(
                button(text(format!("{grp}B")).size(11))
                    .padding([3, 9])
                    .style(move |_, s| theme::pill_button(mode, active, s))
                    .on_press(Message::SetByteGroup(grp)),
            );
        }

        let radix_row = row![
            text("Offset Radix").size(12).width(Length::Fixed(140.0)),
            button(text("Hex").size(11))
                .padding([3, 10])
                .style(move |_, s| theme::pill_button(mode, !self.grid_config.decimal_offsets, s))
                .on_press(Message::SetOffsetBase(false)),
            button(text("Decimal").size(11))
                .padding([3, 10])
                .style(move |_, s| theme::pill_button(mode, self.grid_config.decimal_offsets, s))
                .on_press(Message::SetOffsetBase(true)),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let mut enc_row = row![text("Text Encoding").size(12).width(Length::Fixed(140.0))]
            .spacing(6)
            .align_y(Alignment::Center);
        for enc in TextEncoding::ALL {
            let active = self.grid_config.text_encoding == *enc;
            enc_row = enc_row.push(
                button(text(enc.label()).size(11))
                    .padding([3, 8])
                    .style(move |_, s| theme::pill_button(mode, active, s))
                    .on_press(Message::SetTextEncoding(*enc)),
            );
        }

        let endian_row = row![
            text("Inspector Endian")
                .size(12)
                .width(Length::Fixed(140.0)),
            button(text("Little Endian").size(11))
                .padding([3, 9])
                .style(move |_, s| {
                    theme::pill_button(mode, self.endianness == Endianness::Little, s)
                })
                .on_press_maybe(
                    (self.endianness != Endianness::Little).then_some(Message::ToggleEndianness)
                ),
            button(text("Big Endian").size(11))
                .padding([3, 9])
                .style(move |_, s| {
                    theme::pill_button(mode, self.endianness == Endianness::Big, s)
                })
                .on_press_maybe(
                    (self.endianness != Endianness::Big).then_some(Message::ToggleEndianness)
                ),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let ro_row = row![
            text("Open Files Read-Only")
                .size(12)
                .width(Length::Fixed(140.0)),
            button(
                text(if self.config.default_read_only {
                    "On (Safe)"
                } else {
                    "Off (Writable)"
                })
                .size(11)
            )
            .padding([3, 10])
            .style(move |_, s| theme::pill_button(mode, self.config.default_read_only, s))
            .on_press(Message::SetDefaultReadOnly(!self.config.default_read_only)),
            text("Protect newly opened files from accidental edits")
                .size(11)
                .color(muted),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let edit_mode_row = row![
            text("Default Edit Mode")
                .size(12)
                .width(Length::Fixed(140.0)),
            button(text("Overwrite").size(11))
                .padding([3, 9])
                .style(move |_, s| {
                    theme::pill_button(
                        mode,
                        self.config.default_edit_mode == crate::config::ConfigEditMode::Overwrite,
                        s,
                    )
                })
                .on_press(Message::SetDefaultEditMode(EditMode::Overwrite)),
            button(text("Insert").size(11))
                .padding([3, 9])
                .style(move |_, s| {
                    theme::pill_button(
                        mode,
                        self.config.default_edit_mode == crate::config::ConfigEditMode::Insert,
                        s,
                    )
                })
                .on_press(Message::SetDefaultEditMode(EditMode::Insert)),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let integrity_row = row![
            text("Pre-Save Check").size(12).width(Length::Fixed(140.0)),
            button(
                text(if self.config.pre_save_integrity_check {
                    "On"
                } else {
                    "Off"
                })
                .size(11)
            )
            .padding([3, 10])
            .style(move |_, s| theme::pill_button(mode, self.config.pre_save_integrity_check, s))
            .on_press(Message::SetPreSaveIntegrityCheck(
                !self.config.pre_save_integrity_check
            )),
            text("Run format checksum/size repair checklist on Save")
                .size(11)
                .color(muted),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let mut watch_row = row![
            text("Watch Poll Interval")
                .size(12)
                .width(Length::Fixed(140.0))
        ]
        .spacing(6)
        .align_y(Alignment::Center);
        for (ms, label) in [
            (300u64, "300 ms (Fast)"),
            (600, "600 ms (Balanced)"),
            (1500, "1500 ms (Quiet)"),
        ] {
            let active = self.config.watch_poll_ms == ms;
            watch_row = watch_row.push(
                button(text(label).size(11))
                    .padding([3, 8])
                    .style(move |_, s| theme::pill_button(mode, active, s))
                    .on_press(Message::SetWatchPollMs(ms)),
            );
        }

        let restore_session_row = row![
            text("Session Restore").size(12).width(Length::Fixed(140.0)),
            button(
                text(if self.config.restore_last_session {
                    "On (Restore Tabs)"
                } else {
                    "Off"
                })
                .size(11),
            )
            .padding([3, 10])
            .style(move |_, s| theme::pill_button(mode, self.config.restore_last_session, s))
            .on_press(Message::SetRestoreLastSession(
                !self.config.restore_last_session
            )),
            text("Reopen previous file tabs & cursors when launched with no files")
                .size(11)
                .color(muted),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let mut font_size_row = row![text("Grid Font Size").size(12).width(Length::Fixed(140.0))]
            .spacing(6)
            .align_y(Alignment::Center);
        for fs in HexFontSize::ALL {
            let active = self.config.font_size == *fs;
            font_size_row = font_size_row.push(
                button(text(fs.label()).size(11))
                    .padding([3, 9])
                    .style(move |_, s| theme::pill_button(mode, active, s))
                    .on_press(Message::SetFontSize(*fs)),
            );
        }

        let mut mem_profile_row = row![text("Memory Budget").size(12).width(Length::Fixed(140.0))]
            .spacing(6)
            .align_y(Alignment::Center);
        for prof in MemoryProfile::ALL {
            let active = self.config.memory_profile == *prof;
            mem_profile_row = mem_profile_row.push(
                button(text(prof.label()).size(11))
                    .padding([3, 10])
                    .style(move |_, s| theme::pill_button(mode, active, s))
                    .on_press(Message::SetMemoryProfile(*prof)),
            );
        }

        let mem_summary = text(self.config.memory_profile.summary())
            .size(11)
            .color(muted);

        let cached_bytes = self.total_cached_page_bytes() as u64;
        let cache_status_row = row![
            text(format!(
                "Live Page Cache: {} across {} open tab(s)",
                fmt_bytes_human(cached_bytes),
                self.tab_count()
            ))
            .size(11)
            .color(muted)
            .width(Length::Fill),
            button(text("Free Cache Now").size(11))
                .padding([3, 10])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::ClearPageCaches),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let config_path_label = self
            .config_dir
            .as_ref()
            .map(|p| {
                format!(
                    "Config Dir: {}",
                    truncate_chars(&p.display().to_string(), 62)
                )
            })
            .unwrap_or_else(|| "Config Dir: (ephemeral / in-memory session)".to_owned());
        let storage_row = row![
            text(config_path_label)
                .size(11)
                .color(muted)
                .width(Length::Fill),
            button(text("Open Folder").size(11))
                .padding([3, 8])
                .style(move |_, s| theme::subtle_button(mode, false, s))
                .on_press(Message::OpenConfigFolder),
            button(text("Copy Path").size(11))
                .padding([3, 8])
                .style(move |_, s| theme::subtle_button(mode, false, s))
                .on_press(Message::CopyConfigDirPath),
            button(text(format!("Clear Recent ({})", self.config.recent_files.len())).size(11))
                .padding([3, 8])
                .style(move |_, s| theme::subtle_button(mode, false, s))
                .on_press(Message::ClearRecentFiles),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let body_col = column![
            text("Appearance & Hex Grid").size(12),
            theme_row,
            font_size_row,
            hex_case_row,
            dim_nulls_row,
            tints_row,
            text_col_row,
            menu_divider(mode),
            text("Layout & Decoding").size(12),
            bpr_row,
            grp_row,
            radix_row,
            enc_row,
            endian_row,
            menu_divider(mode),
            text("Editing, Safety & Watch").size(12),
            ro_row,
            edit_mode_row,
            integrity_row,
            watch_row,
            restore_session_row,
            menu_divider(mode),
            text("Memory Budget & Storage").size(12),
            mem_profile_row,
            mem_summary,
            cache_status_row,
            storage_row,
        ]
        .spacing(6);

        let body_scroll = container(scrollable(body_col).height(Length::Shrink))
            .max_height(body_max_h)
            .width(Length::Fill);

        let footer_row = row![
            button(text("Reset Defaults").size(12))
                .padding([4, 10])
                .style(move |_, s| theme::subtle_button(mode, false, s))
                .on_press(Message::ResetSettingsToDefaults),
            Space::new().width(Length::Fill),
            button(text("Close").size(12))
                .padding([4, 12])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::CloseSettings),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        let card_col = column![
            header_row,
            menu_divider(mode),
            body_scroll,
            menu_divider(mode),
            footer_row
        ]
        .spacing(8);

        let card = opaque(
            container(card_col)
                .width(Length::Fixed(modal_w))
                .padding(12)
                .style(move |_| theme::menu_popover(mode)),
        );

        let left = ((self.window_size.width - modal_w) * 0.5).max(12.0);
        container(card)
            .padding(Padding {
                top: 44.0,
                right: 0.0,
                bottom: 0.0,
                left,
            })
            .into()
    }

    fn view_command_palette(&self) -> Element<'_, Message> {
        let mode = self.theme_mode;
        let (all_items, anomaly_count) = self.build_palette_items();
        let filtered = filter_and_rank(all_items, &self.command_palette_query, 24);
        let selected = if filtered.is_empty() {
            0
        } else {
            self.command_palette_selected.min(filtered.len() - 1)
        };

        let mut search_row = row![
            text_input(
                "Type command, node, bookmark, or tab... (! anomalies, @ nodes, > cmds, # tabs)",
                &self.command_palette_query,
            )
            .id(Id::new(PALETTE_INPUT_ID))
            .on_input(Message::CommandPaletteQueryChanged)
            .on_submit(Message::CommandPaletteExecuteSelected)
            .width(Length::Fill)
            .size(13),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        if anomaly_count > 0 {
            let active_anom = self.command_palette_query.trim_start().starts_with('!');
            search_row = search_row.push(with_tooltip(
                mode,
                button(text(format!("! {anomaly_count}")).size(11))
                    .padding([3, 7])
                    .style(move |_, s| {
                        if active_anom {
                            theme::accent_button(mode, s)
                        } else {
                            theme::pill_button(mode, true, s)
                        }
                    })
                    .on_press(Message::CommandPaletteQueryChanged(if active_anom {
                        String::new()
                    } else {
                        "!".to_owned()
                    })),
                "Filter to detected anomalies (broken checksums, disk changes, unsaved edits, diff hunks)",
                tooltip::Position::Bottom,
            ));
        }

        let list_body: Element<'_, Message> = if filtered.is_empty() {
            container(
                text("No matching commands, structure nodes, bookmarks, or anomalies.")
                    .size(12)
                    .color(theme::muted_text_color(mode)),
            )
            .padding([10, 8])
            .into()
        } else {
            let mut list_col = column![].spacing(2);
            for (idx, item) in filtered.into_iter().enumerate() {
                let is_sel = idx == selected;
                let badge_txt = format!("[{}]", item.category.badge());
                let mut entry_row = row![
                    text(badge_txt)
                        .size(11)
                        .color(if item.category == PaletteCategory::Anomaly {
                            Color::from_rgb8(0xEB, 0xCB, 0x8B)
                        } else {
                            theme::muted_text_color(mode)
                        }),
                    text(truncate_chars(&item.title, 44)).size(12),
                    Space::new().width(Length::Fill),
                ]
                .spacing(6)
                .align_y(Alignment::Center);

                if !item.detail.is_empty() {
                    entry_row = entry_row.push(
                        text(truncate_chars(&item.detail, 26))
                            .size(11)
                            .color(theme::muted_text_color(mode)),
                    );
                }
                if let Some(sc) = item.shortcut {
                    entry_row =
                        entry_row.push(text(sc).size(11).color(theme::muted_text_color(mode)));
                }

                list_col = list_col.push(
                    button(entry_row)
                        .width(Length::Fill)
                        .padding([4, 8])
                        .style(move |_, s| {
                            if is_sel {
                                theme::pill_button(mode, true, s)
                            } else {
                                theme::menu_item_button(mode, s)
                            }
                        })
                        .on_press(Message::CommandPaletteInvoke(Box::new(item.action))),
                );
            }
            container(scrollable(list_col).height(Length::Shrink))
                .max_height(310.0)
                .width(Length::Fill)
                .into()
        };

        let footer = text("Up/Down navigate  |  Enter execute  |  Esc close  |  ! anomalies  @ nodes  > cmds  # tabs")
            .size(10)
            .color(theme::muted_text_color(mode));

        let palette_w = (self.window_size.width - 24.0).clamp(320.0, 580.0);
        let card = opaque(
            container(
                column![
                    search_row,
                    menu_divider(mode),
                    list_body,
                    menu_divider(mode),
                    footer
                ]
                .spacing(4),
            )
            .width(Length::Fixed(palette_w))
            .padding(8)
            .style(move |_| theme::menu_popover(mode)),
        );

        let left = ((self.window_size.width - palette_w) * 0.5).max(12.0);
        container(card)
            .padding(Padding {
                top: 48.0,
                right: 0.0,
                bottom: 0.0,
                left,
            })
            .into()
    }

    fn build_palette_items(&self) -> (Vec<PaletteItem<Message>>, usize) {
        let mut items = Vec::new();
        let anomaly_count = self.collect_palette_anomalies(&mut items);

        // Inactive tabs: quick switch & diff actions
        let active_idx = self.active_tab_index();
        for idx in (0..self.tab_count()).filter(|&i| i != active_idx) {
            if let Some(tab) = self.tab_snapshot_at(idx) {
                let dirty = if tab.doc.is_dirty() { " *" } else { "" };
                let label = tab_label(&tab.doc, tab.tab_title.as_deref());
                items.push(PaletteItem {
                    category: PaletteCategory::Tab,
                    title: format!("Switch to Tab #{}: {label}{dirty}", idx + 1),
                    detail: format!("{} B", tab.doc.len()),
                    keywords: format!("tab switch {label}"),
                    shortcut: None,
                    action: Message::SwitchTab(idx),
                });
                items.push(PaletteItem {
                    category: PaletteCategory::Tab,
                    title: format!("Compare Active Tab with Tab #{}: {label}{dirty}", idx + 1),
                    detail: "Binary Diff".to_owned(),
                    keywords: format!("diff compare tab {label}"),
                    shortcut: None,
                    action: Message::DiffWithTab(idx),
                });
            }
        }

        // Saved bookmarks
        for bm in &self.bookmarks {
            items.push(PaletteItem {
                category: PaletteCategory::Bookmark,
                title: format!("Bookmark: {}", bm.label),
                detail: format!("0x{:X} ({} B)", bm.offset, bm.length.max(1)),
                keywords: format!("bookmark {} 0x{:X}", bm.color.label(), bm.offset),
                shortcut: None,
                action: Message::JumpBookmark(bm.offset),
            });
        }

        // Loaded structure tree nodes
        for root in &self.parsed.roots {
            if items.len() >= 320 {
                break;
            }
            collect_palette_nodes(root, "", &mut items, 320);
        }

        self.collect_palette_commands(&mut items);
        (items, anomaly_count)
    }

    fn collect_palette_anomalies(&self, out: &mut Vec<PaletteItem<Message>>) -> usize {
        let before = out.len();
        let writable = !self.doc.read_only();

        let mut stack: Vec<(&StructureNode, String)> = self
            .parsed
            .roots
            .iter()
            .rev()
            .map(|r| (r, r.name.clone()))
            .collect();
        let mut visited = 0usize;
        let mut has_repair_nodes = false;
        while let Some((node, path)) = stack.pop() {
            visited += 1;
            if visited > 256 {
                break;
            }
            if let Some(repair) = &node.repair_bytes {
                has_repair_nodes = true;
                let (title, action) = if writable {
                    (
                        format!("Fix Checksum: {path}"),
                        Message::ApplyNodeRepair {
                            offset: node.offset,
                            bytes: repair.clone(),
                            label: node.name.clone(),
                        },
                    )
                } else {
                    (
                        format!("Broken Checksum: {path}"),
                        Message::TreeSelectNode {
                            offset: node.offset,
                            length: node.length,
                        },
                    )
                };
                out.push(PaletteItem {
                    category: PaletteCategory::Anomaly,
                    title,
                    detail: format!("0x{:X} — {}", node.offset, node.summary),
                    keywords: format!("anomaly repair checksum crc broken {path}"),
                    shortcut: None,
                    action,
                });
            }
            for child in node.children.iter().rev() {
                stack.push((child, format!("{path}/{}", child.name)));
            }
        }
        if has_repair_nodes && writable {
            out.push(PaletteItem {
                category: PaletteCategory::Anomaly,
                title: "Open Integrity Repair Checklist".to_owned(),
                detail: "Scan & repair all stale CRCs/checksums".to_owned(),
                keywords: "anomaly repair integrity checklist crc checksum".to_owned(),
                shortcut: None,
                action: Message::RunIntegrityCheck,
            });
        }

        if self.external_change_detected {
            out.push(PaletteItem {
                category: PaletteCategory::Anomaly,
                title: "File Modified on Disk — Reload".to_owned(),
                detail: "External change detected".to_owned(),
                keywords: "anomaly reload external disk modified".to_owned(),
                shortcut: None,
                action: Message::ReloadExternalFile,
            });
        }
        if let Some(delta) = &self.watch_delta
            && (delta.changed_bytes.is_some_and(|b| b > 0) || delta.old_len != delta.new_len)
        {
            if let Some(off) = delta.first_change_offset {
                out.push(PaletteItem {
                    category: PaletteCategory::Anomaly,
                    title: "Watch Build Delta: Jump to First Change".to_owned(),
                    detail: format!("Build #{} @ 0x{off:X}", delta.reload_seq),
                    keywords: "anomaly watch build delta jump first change reload".to_owned(),
                    shortcut: None,
                    action: Message::WatchJumpFirstChange,
                });
            }
            if self.watch_prev_doc.is_some() {
                out.push(PaletteItem {
                    category: PaletteCategory::Anomaly,
                    title: "Watch Build Delta: Diff vs Previous Build".to_owned(),
                    detail: format_watch_delta_brief(delta),
                    keywords: "anomaly watch build delta diff previous reload".to_owned(),
                    shortcut: None,
                    action: Message::WatchDiffPrevious,
                });
            }
        }
        if self.doc.is_dirty() && self.diff.is_none() {
            out.push(PaletteItem {
                category: PaletteCategory::Anomaly,
                title: "Unsaved Edits — Diff Against Original".to_owned(),
                detail: format!("Modified buffer ({} B)", self.doc.len()),
                keywords: "anomaly dirty unsaved edits diff original".to_owned(),
                shortcut: None,
                action: Message::OpenUnsavedDiff,
            });
        }
        if let Some(diff) = &self.diff
            && let Some(res) = &diff.result
            && !res.hunks.is_empty()
        {
            out.push(PaletteItem {
                category: PaletteCategory::Anomaly,
                title: format!("Next Diff Hunk ({} total)", res.hunks.len()),
                detail: format!("{} differing B", res.differing_bytes),
                keywords: "anomaly diff hunk next jump".to_owned(),
                shortcut: Some("F8".to_owned()),
                action: Message::DiffNextHunk,
            });
            for (i, h) in res.hunks.iter().take(8).enumerate() {
                out.push(PaletteItem {
                    category: PaletteCategory::Anomaly,
                    title: format!("Jump Diff Hunk #{} ({:?})", i + 1, h.kind),
                    detail: format!("L:0x{:X} (+{}B)", h.left_offset, h.left_len),
                    keywords: format!("anomaly diff hunk jump {}", i + 1),
                    shortcut: None,
                    action: Message::DiffJumpHunk(i),
                });
            }
        }

        out.len() - before
    }

    fn collect_palette_commands(&self, out: &mut Vec<PaletteItem<Message>>) {
        let writable = !self.doc.read_only();
        let has_sel = self.selection.is_some();
        let can_export_patch = self.diff.is_some() || self.doc.is_dirty();
        let mut push_cmd = |title: &str,
                            detail: &str,
                            keywords: &str,
                            shortcut: Option<String>,
                            action: Message| {
            out.push(PaletteItem {
                category: PaletteCategory::Command,
                title: title.to_owned(),
                detail: detail.to_owned(),
                keywords: keywords.to_owned(),
                shortcut,
                action,
            });
        };

        push_cmd(
            "New Empty File",
            "File",
            "create untitled blank",
            Some(shortcut_label("N")),
            Message::NewFile,
        );
        push_cmd(
            "Open File...",
            "File",
            "open file browse",
            Some(shortcut_label("O")),
            Message::RequestOpenDialog,
        );
        push_cmd(
            "Open File in New Tab...",
            "File",
            "tab open",
            Some(shortcut_label("T")),
            Message::RequestNewTabDialog,
        );
        push_cmd(
            "Settings / Preferences...",
            "File",
            "settings preferences memory config cache theme",
            Some(shortcut_label(",")),
            Message::ToggleSettings,
        );
        push_cmd(
            "Toggle Restore Last Session on Launch",
            "Settings",
            "session restore startup launch",
            None,
            Message::SetRestoreLastSession(!self.config.restore_last_session),
        );
        push_cmd(
            "Free Cached File Pages",
            "Memory",
            "clear cache flush memory pages",
            None,
            Message::ClearPageCaches,
        );
        push_cmd(
            "Zoom In Hex Grid",
            "View",
            "font size zoom larger",
            Some(shortcut_label("=")),
            Message::ZoomIn,
        );
        push_cmd(
            "Zoom Out Hex Grid",
            "View",
            "font size zoom smaller",
            Some(shortcut_label("-")),
            Message::ZoomOut,
        );
        push_cmd(
            "Reset Zoom (100%)",
            "View",
            "font size zoom reset",
            Some(shortcut_label("0")),
            Message::ZoomReset,
        );
        for fs in HexFontSize::ALL {
            push_cmd(
                &format!("Font Size: {}", fs.label()),
                "View",
                "font size zoom scale",
                None,
                Message::SetFontSize(*fs),
            );
        }
        push_cmd(
            "Toggle Hex Case (UPPER / lower)",
            "View",
            "hex uppercase lowercase formatting",
            None,
            Message::SetLowercaseHex(!self.config.lowercase_hex),
        );
        push_cmd(
            "Toggle Dim 0x00 Null Bytes",
            "View",
            "dim null zero bytes",
            None,
            Message::SetDimNullBytes(!self.config.dim_null_bytes),
        );
        push_cmd(
            "Toggle Structure Color Tints",
            "View",
            "structure tints highlights colors",
            None,
            Message::SetShowStructureTints(!self.config.show_structure_tints),
        );
        push_cmd(
            "Toggle Text Column",
            "View",
            "ascii text column show hide",
            None,
            Message::SetShowTextColumn(!self.config.show_text_column),
        );
        if writable && (self.doc.is_dirty() || self.doc.path().is_none()) {
            push_cmd(
                "Save",
                "File",
                "write disk",
                Some(shortcut_label("S")),
                Message::Save,
            );
        }
        push_cmd(
            "Save As...",
            "File",
            "write copy path",
            Some(shortcut_label("Shift+S")),
            Message::RequestSaveAs,
        );
        if self.doc.is_dirty() {
            push_cmd(
                "Revert to Saved...",
                "File",
                "discard unsaved edits reload reset",
                None,
                Message::RequestRevertToSaved,
            );
        }
        if has_sel {
            push_cmd(
                "Open Selection in New Virtual Tab",
                "File",
                "slice virtual extract tab",
                None,
                Message::OpenSelectionInTab,
            );
            push_cmd(
                "Save Selection As...",
                "File",
                "export bytes",
                None,
                Message::RequestSaveSelection,
            );
        }
        if self.tab_count() > 1 {
            push_cmd(
                "Close Active Tab",
                "File",
                "tab close",
                Some(shortcut_label("W")),
                Message::RequestCloseTab(self.active_tab_index()),
            );
        }
        push_cmd(
            "Open Workspace...",
            "File",
            "session toml",
            None,
            Message::RequestOpenWorkspace,
        );
        push_cmd(
            "Save Workspace...",
            "File",
            "session toml",
            None,
            Message::RequestSaveWorkspace,
        );
        if self.doc.path().is_some() {
            push_cmd(
                "Toggle Watch File Mode (Auto-Reload & Build Delta)",
                "File",
                "watch reload monitor build delta live",
                None,
                Message::ToggleWatchMode,
            );
        }

        if self.doc.can_undo() {
            push_cmd(
                "Undo",
                "Edit",
                "revert history",
                Some(shortcut_label("Z")),
                Message::Undo,
            );
        }
        if self.doc.can_redo() {
            push_cmd(
                "Redo",
                "Edit",
                "repeat history",
                Some(shortcut_label("Shift+Z")),
                Message::Redo,
            );
        }
        if !self.doc.is_empty() {
            push_cmd(
                "Copy as Spaced Hex",
                "Edit",
                "copy hex clipboard",
                Some(shortcut_label("C")),
                Message::CopyAs(CopyFormat::SpacedHex),
            );
            push_cmd(
                "Copy as ASCII Text",
                "Edit",
                "copy text",
                None,
                Message::CopyAs(CopyFormat::AsciiText),
            );
            push_cmd(
                "Copy as C Array",
                "Edit",
                "copy c array",
                None,
                Message::CopyAs(CopyFormat::CArray),
            );
            push_cmd(
                "Copy as Rust Array",
                "Edit",
                "copy rust u8",
                None,
                Message::CopyAs(CopyFormat::RustArray),
            );
            push_cmd(
                "Copy as Base64",
                "Edit",
                "copy base64",
                None,
                Message::CopyAs(CopyFormat::Base64),
            );
            push_cmd(
                "Copy as Hex Dump (xxd)",
                "Edit",
                "copy hex dump text",
                None,
                Message::CopyAs(CopyFormat::HexDump),
            );
            push_cmd(
                "Copy as Markdown Hex Table",
                "Edit",
                "copy markdown table dump",
                None,
                Message::CopyAs(CopyFormat::MarkdownTable),
            );
            push_cmd(
                "Export Hex Dump / Markdown...",
                "File",
                "export save hex dump xxd markdown",
                None,
                Message::RequestExportHexDump,
            );
            push_cmd(
                "Search Selected Bytes",
                "Edit",
                "find hex",
                None,
                Message::SearchSelectedBytes,
            );
            push_cmd(
                "Select Block / Range...",
                "Edit",
                "select range offset length",
                Some(shortcut_label("E")),
                Message::ToggleBar(ActiveBar::SelectRange),
            );
            push_cmd(
                "Select All Bytes",
                "Edit",
                "select whole document",
                None,
                Message::SelectAll,
            );
        }
        if !self.nav_back.is_empty() {
            push_cmd(
                "Navigate Back",
                "Navigation",
                "jump history back previous",
                Some(shortcut_label("[")),
                Message::NavigateBack,
            );
        }
        if !self.nav_forward.is_empty() {
            push_cmd(
                "Navigate Forward",
                "Navigation",
                "jump history forward next",
                Some(shortcut_label("]")),
                Message::NavigateForward,
            );
        }
        for width in [PointerWidth::U32, PointerWidth::U64] {
            if let Some(raw) = self.read_pointer_value(self.cursor, width)
                && let Ok((target, _)) = self.resolve_pointer_target(raw)
            {
                push_cmd(
                    &format!("Follow {} Pointer at Cursor", width.label()),
                    &format!("0x{raw:X} -> 0x{target:X}"),
                    "follow pointer dereference jump va",
                    None,
                    Message::FollowPointer {
                        offset: self.cursor,
                        width,
                    },
                );
            }
        }
        if writable {
            push_cmd(
                "Paste (Smart)",
                "Edit",
                "clipboard paste",
                Some(shortcut_label("V")),
                Message::RequestPaste,
            );
            push_cmd(
                "Fill / Transform Bytes...",
                "Edit",
                "xor shift swap fill insert",
                Some(shortcut_label("Shift+T")),
                Message::ToggleBar(ActiveBar::Transform),
            );
            push_cmd(
                "Zero Byte / Selection (0x00)",
                "Edit",
                "fill zero clear",
                None,
                Message::ZeroSelectionOrCursor,
            );
            if has_sel {
                push_cmd(
                    "Delete Selected Bytes",
                    "Edit",
                    "remove cut range",
                    None,
                    Message::DeleteSelection,
                );
            }
            push_cmd(
                "Insert File at Cursor...",
                "Edit",
                "inject append bytes",
                None,
                Message::RequestInsertFile,
            );
        }
        push_cmd(
            "Toggle Insert / Overwrite Mode",
            "Edit",
            "edit mode",
            Some(shortcut_label("I")),
            Message::ToggleEditMode,
        );
        push_cmd(
            "Toggle Endianness (LE / BE)",
            "Inspector",
            "endian little big byte order",
            None,
            Message::ToggleEndianness,
        );

        push_cmd(
            "Find / Replace...",
            "View",
            "search wildcard regex utf16",
            Some(shortcut_label("F")),
            Message::ToggleBar(ActiveBar::Search),
        );
        push_cmd(
            "Go to Offset / Virtual Address...",
            "View",
            "jump navigate @base",
            Some(shortcut_label("G")),
            Message::ToggleBar(ActiveBar::GoTo),
        );
        push_cmd(
            "Add Bookmark Here...",
            "View",
            "bookmark annotate",
            Some(shortcut_label("B")),
            Message::ToggleBar(ActiveBar::Bookmarks),
        );
        if self.diff.is_none() {
            push_cmd(
                "Toggle Dual-Pane Split View",
                "View",
                "split pane viewport",
                None,
                Message::ToggleSplitView,
            );
        }
        push_cmd(
            "Set Virtual Base Address...",
            "View",
            "rebase offset address",
            None,
            Message::ToggleBar(ActiveBar::BaseAddress),
        );
        push_cmd(
            "Toggle Hex / Decimal Offsets",
            "View",
            "offset radix",
            None,
            Message::SetOffsetBase(!self.grid_config.decimal_offsets),
        );
        for enc in TextEncoding::ALL {
            push_cmd(
                &format!("Text Encoding: {}", enc.label()),
                "View",
                "charset decode text column",
                None,
                Message::SetTextEncoding(*enc),
            );
        }
        for grp in [1usize, 2, 4, 8] {
            push_cmd(
                &format!("Byte Grouping: {grp}-byte"),
                "View",
                "word dword qword grouping",
                None,
                Message::SetByteGroup(grp),
            );
        }
        for bpr in [8usize, 16, 32] {
            push_cmd(
                &format!("Row Width: {bpr} bytes/row"),
                "View",
                "columns width",
                None,
                Message::SetBytesPerRow(bpr),
            );
        }
        for tm in THEME_MODES {
            push_cmd(
                &format!("Theme: {}", tm.label()),
                "View",
                "color dark light contrast",
                None,
                Message::SetTheme(tm),
            );
        }

        if self.diff.is_some() {
            push_cmd(
                "Close Binary Diff",
                "Tools",
                "compare exit",
                None,
                Message::CloseDiff,
            );
            push_cmd(
                "Toggle Diff Hunks Drawer",
                "Tools",
                "hunks list",
                None,
                Message::ToggleDiffHunksDrawer,
            );
        } else {
            push_cmd(
                "Compare with File (Diff)...",
                "Tools",
                "binary diff compare",
                None,
                Message::RequestDiffDialog,
            );
        }
        push_cmd(
            "Extract Strings...",
            "Tools",
            "strings ascii utf16le utf16be",
            None,
            Message::ToggleBar(ActiveBar::Strings),
        );
        push_cmd(
            "Custom CRC Calculator...",
            "Tools",
            "crc16 crc32 crc64 polynomial",
            None,
            Message::ToggleBar(ActiveBar::CustomCrc),
        );
        push_cmd(
            "Check & Repair Integrity (Checksums / CRCs)",
            "Tools",
            "integrity repair checksum crc png pe wav tar schema verify",
            None,
            Message::RunIntegrityCheck,
        );
        push_cmd(
            "Compute Whole-File Stats & Histogram",
            "Tools",
            "hash sha256 blake3 entropy histogram",
            None,
            Message::ComputeFileStats,
        );
        push_cmd(
            "Patch Bar (Export / Apply)...",
            "Tools",
            "bps ips hexpatch",
            None,
            Message::ToggleBar(ActiveBar::Patch),
        );
        if can_export_patch {
            push_cmd(
                "Export BPS Patch (Recommended)...",
                "Tools",
                "bps binary patch verified",
                None,
                Message::RequestExportPatch(PatchFormat::Bps),
            );
            push_cmd(
                "Export IPS Patch (Legacy <=16M)...",
                "Tools",
                "ips binary patch",
                None,
                Message::RequestExportPatch(PatchFormat::Ips),
            );
            push_cmd(
                "Export Hex Text Patch (.hexpatch)...",
                "Tools",
                "unified hex patch",
                None,
                Message::RequestExportPatch(PatchFormat::UnifiedHex),
            );
        }
        if writable {
            push_cmd(
                "Apply Patch File...",
                "Tools",
                "bps ips hexpatch import",
                None,
                Message::RequestImportPatch,
            );
        }
        push_cmd(
            "Split / Concatenate Files...",
            "Tools",
            "slice join chunks",
            None,
            Message::ToggleBar(ActiveBar::FileTools),
        );
        push_cmd(
            "Manage User Schemas (Auto-Detect)...",
            "Parser",
            "schema install remove manager folder auto detect",
            None,
            Message::OpenSchemaManager,
        );
        push_cmd(
            "Install Schema for Auto-Detect (.toml)...",
            "Parser",
            "schema install add persistent auto detect",
            None,
            Message::RequestInstallSchema,
        );
        push_cmd(
            "Import Kaitai Struct Schema (.ksy)...",
            "Parser",
            "schema kaitai ksy import convert toml",
            None,
            Message::RequestImportKsy,
        );
        push_cmd(
            "Create Starter Schema from Current File",
            "Parser",
            "schema generate template magic extension",
            None,
            Message::CreateStarterSchemaFromFile,
        );
        push_cmd(
            "Load Custom Schema (.toml)...",
            "Parser",
            "schema toml",
            None,
            Message::RequestSchemaDialog,
        );
        push_cmd(
            "Reload User Schemas",
            "Parser",
            "schema refresh",
            None,
            Message::ReloadSchemas,
        );
        push_cmd(
            "Parse as Protobuf (Wire Format)",
            "Parser",
            "protobuf varint format",
            None,
            Message::SetFormatOverride(Some(FormatKind::Protobuf)),
        );
        if self.explicit_schema.is_some() || self.explicit_format.is_some() {
            push_cmd(
                "Reset Parser to Auto",
                "Parser",
                "auto sniff",
                None,
                Message::ClearExplicitSchema,
            );
        }
        if !self.parsed.roots.is_empty() || self.explicit_schema.is_some() || !self.doc.is_empty() {
            for fmt in [
                LayoutExportFormat::CStruct,
                LayoutExportFormat::RustStruct,
                LayoutExportFormat::Csv,
            ] {
                push_cmd(
                    &format!("Copy Layout as {}", fmt.display_name()),
                    "Parser",
                    &format!("export copy struct codegen schema {}", fmt.cli_name()),
                    None,
                    Message::CopyLayoutExport(fmt),
                );
                push_cmd(
                    &format!("Export Layout as {}...", fmt.display_name()),
                    "Parser",
                    &format!("export save file struct codegen schema {}", fmt.cli_name()),
                    None,
                    Message::RequestExportLayout(fmt),
                );
            }
        }
    }

    fn view_tab_bar(&self) -> Option<Element<'_, Message>> {
        if self.tab_count() <= 1 {
            return None;
        }
        let mode = self.theme_mode;
        let active_idx = self.active_tab_index();
        let mut tabs_row = row![].spacing(4).align_y(Alignment::Center);

        for idx in 0..self.tab_count() {
            let is_active = idx == active_idx;
            let (label, dirty, ro) = self.tab_header_info(idx);
            let watched = self.is_tab_watched(idx);
            let title = format!(
                "{label}{}{}{}",
                if dirty { " *" } else { "" },
                if ro { " [RO]" } else { "" },
                if watched { " [WATCH]" } else { "" }
            );
            let mut tab_item = row![
                button(text(title).size(11))
                    .padding([2, 6])
                    .style(move |_, s| theme::pill_button(mode, is_active, s))
                    .on_press(Message::SwitchTab(idx)),
            ]
            .spacing(1)
            .align_y(Alignment::Center);
            if !is_active {
                tab_item = tab_item.push(with_tooltip(
                    mode,
                    button(text("Diff").size(10))
                        .padding([2, 5])
                        .style(move |_, s| theme::subtle_button(mode, false, s))
                        .on_press(Message::DiffWithTab(idx)),
                    "Compare the active tab against this tab",
                    tooltip::Position::Bottom,
                ));
            }
            tab_item = tab_item.push(
                button(text("x").size(11))
                    .padding([2, 5])
                    .style(move |_, s| theme::subtle_button(mode, false, s))
                    .on_press(Message::RequestCloseTab(idx)),
            );
            tabs_row = tabs_row.push(tab_item);
        }

        tabs_row = tabs_row.push(with_tooltip(
            mode,
            button(text("+").size(12))
                .padding([1, 7])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::NewFile),
            "New empty file",
            tooltip::Position::Bottom,
        ));

        Some(
            container(
                scrollable(tabs_row)
                    .direction(scrollable::Direction::Horizontal(
                        scrollable::Scrollbar::new().width(4).scroller_width(4),
                    ))
                    .width(Length::Fill),
            )
            .padding([3, 6])
            .style(move |_| theme::toolbar_panel(mode))
            .into(),
        )
    }

    fn view_confirm_bar(&self) -> Option<Element<'_, Message>> {
        let mode = self.theme_mode;
        let (prompt, save_btn, discard_label) = match &self.pending_confirm {
            None => return None,
            Some(PendingAction::CloseWindow(_)) => (
                "Document has unsaved modifications. Save before closing?",
                true,
                "Discard",
            ),
            Some(PendingAction::CloseTab(_)) => (
                "Tab has unsaved modifications. Save before closing tab?",
                true,
                "Discard",
            ),
            Some(PendingAction::OpenDialog) | Some(PendingAction::OpenPath(_)) => (
                "Document has unsaved modifications. Save before opening another file?",
                true,
                "Discard",
            ),
            Some(PendingAction::OpenWorkspaceDialog)
            | Some(PendingAction::OpenWorkspacePath(_)) => (
                "Document has unsaved modifications. Save before opening workspace?",
                true,
                "Discard",
            ),
            Some(PendingAction::RevertToSaved) => (
                "Discard all unsaved edits and revert to last saved state?",
                false,
                "Revert (Discard Edits)",
            ),
        };

        let mut bar_row = row![text(prompt).size(13), Space::new().width(Length::Fill)]
            .spacing(8)
            .align_y(Alignment::Center);
        if save_btn {
            bar_row = bar_row.push(
                button(text("Save & Continue").size(12))
                    .style(move |_, s| theme::accent_button(mode, s))
                    .on_press(Message::ConfirmSaveAndContinue),
            );
        }
        bar_row = bar_row
            .push(
                button(text(discard_label).size(12))
                    .style(move |_, s| {
                        if save_btn {
                            theme::pill_button(mode, false, s)
                        } else {
                            theme::accent_button(mode, s)
                        }
                    })
                    .on_press(Message::ConfirmDiscardAndContinue),
            )
            .push(
                button(text("Cancel").size(12))
                    .style(move |_, s| theme::pill_button(mode, false, s))
                    .on_press(Message::ConfirmCancel),
            );

        Some(
            container(bar_row)
                .padding([5, 8])
                .style(move |_| theme::banner_warning(mode))
                .into(),
        )
    }

    fn view_external_banner(&self) -> Option<Element<'_, Message>> {
        if !self.external_change_detected {
            return None;
        }
        let mode = self.theme_mode;
        let (message, keep_label) = self.external_banner_text();
        let keep_button = keep_label.map(|label| {
            button(text(label).size(12))
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::KeepExternalFile)
        });
        Some(
            container(
                row![
                    text(message).size(13),
                    Space::new().width(Length::Fill),
                    button(text("Reload").size(12))
                        .style(move |_, s| theme::accent_button(mode, s))
                        .on_press(Message::ReloadExternalFile),
                    keep_button,
                ]
                .spacing(8)
                .align_y(Alignment::Center),
            )
            .padding([5, 8])
            .style(move |_| theme::banner_info(mode))
            .into(),
        )
    }

    /// Returns the message of the external-change banner and the label of its Keep button, if
    /// it offers one.
    fn external_banner_text(&self) -> (String, Option<&'static str>) {
        let dirty = self.doc.is_dirty();
        let dirty_note = if dirty {
            " Reloading discards unsaved edits."
        } else {
            ""
        };
        // Keep means "keep the buffer" only while the open file is intact; after an in-place
        // rewrite it keeps the edits over the new contents, and needs an unchanged length.
        let (message, keep_label) = match self.external_change {
            ExternalChange::FileModified { same_len: true } => (
                "File modified in place on disk; Keep edits re-reads the unedited bytes.",
                Some("Keep edits"),
            ),
            ExternalChange::FileModified { same_len: false } => (
                "File modified in place on disk and resized; reload to continue.",
                None,
            ),
            // The file still has the bytes the edits were made against, but saving over it
            // would discard what was appended.
            ExternalChange::Appended if dirty => (
                "File grew on disk; Save As keeps the edits in another file.",
                None,
            ),
            ExternalChange::Appended => ("File grew on disk; reload to see the new bytes.", None),
            ExternalChange::PathChanged | ExternalChange::None => {
                ("Backing file updated on disk.", Some("Keep"))
            }
        };
        (format!("{message}{dirty_note}"), keep_label)
    }

    fn view_watch_delta_banner(&self) -> Option<Element<'_, Message>> {
        let delta = self.watch_delta.as_ref()?;
        let mode = self.theme_mode;
        let summary = format_watch_delta_brief(delta);
        let mut r = row![
            text(truncate_chars(&summary, 110)).size(12),
            Space::new().width(Length::Fill),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        if let Some(off) = delta.first_change_offset {
            r = r.push(
                button(text(format!("Jump 0x{off:X}")).size(11))
                    .padding([3, 8])
                    .style(move |_, s| theme::accent_button(mode, s))
                    .on_press(Message::WatchJumpFirstChange),
            );
        }
        if self.watch_prev_doc.is_some() {
            r = r.push(
                button(text("Diff vs Prev").size(11))
                    .padding([3, 8])
                    .style(move |_, s| theme::pill_button(mode, false, s))
                    .on_press(Message::WatchDiffPrevious),
            );
        }
        if self.watch_mode {
            r = r.push(
                button(text("Stop Watch").size(11))
                    .padding([3, 8])
                    .style(move |_, s| theme::pill_button(mode, false, s))
                    .on_press(Message::ToggleWatchMode),
            );
        }
        r = r.push(
            button(text("Dismiss").size(11))
                .padding([3, 8])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::DismissWatchDelta),
        );

        Some(
            container(r)
                .padding([5, 8])
                .style(move |_| theme::banner_info(mode))
                .into(),
        )
    }

    fn view_diff_bar(&self) -> Option<Element<'_, Message>> {
        let mode = self.theme_mode;
        let diff = self.diff.as_ref()?;
        let summary = match &diff.result {
            None => "Comparing...".to_owned(),
            Some(res) if res.is_identical() => {
                format!("Diff ({}): Identical", res.mode_used.label())
            }
            Some(res) => format!(
                "Diff ({}): {} hunk(s), {} B",
                res.mode_used.label(),
                res.hunks.len(),
                res.differing_bytes
            ),
        };
        let hunk_counter = match (&diff.result, diff.active_hunk) {
            (Some(res), Some(idx)) if !res.hunks.is_empty() => {
                format!("{}/{}", idx + 1, res.hunks.len())
            }
            (Some(res), None) if !res.hunks.is_empty() => format!("0/{}", res.hunks.len()),
            _ => "0/0".to_owned(),
        };
        let has_hunks = diff.result.as_ref().is_some_and(|r| !r.hunks.is_empty());

        let mut prev_btn =
            button(text("Prev").size(12)).style(move |_, s| theme::pill_button(mode, false, s));
        let mut next_btn =
            button(text("Next").size(12)).style(move |_, s| theme::pill_button(mode, false, s));
        if has_hunks {
            prev_btn = prev_btn.on_press(Message::DiffPrevHunk);
            next_btn = next_btn.on_press(Message::DiffNextHunk);
        }
        let mut hunks_btn = button(text("Hunks").size(12))
            .style(move |_, s| theme::pill_button(mode, diff.hunks_drawer_open, s));
        if has_hunks || diff.hunks_drawer_open {
            hunks_btn = hunks_btn.on_press(Message::ToggleDiffHunksDrawer);
        }
        let mut merge_btn = button(text("Merge -> L").size(12))
            .style(move |_, s| theme::pill_button(mode, false, s));
        if !self.doc.read_only()
            && let Some(active_idx) = diff.active_hunk
            && has_hunks
        {
            merge_btn = merge_btn.on_press(Message::DiffMergeHunkToLeft(active_idx));
        }

        Some(
            container(
                row![
                    text(summary).size(12),
                    button(text(format!("Mode: {}", diff.mode.label())).size(12))
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::CycleDiffMode),
                    button(
                        text(if diff.sync_scroll {
                            "Sync: ON"
                        } else {
                            "Sync: OFF"
                        })
                        .size(12),
                    )
                    .style(move |_, s| theme::pill_button(mode, diff.sync_scroll, s))
                    .on_press(Message::ToggleDiffSyncScroll),
                    prev_btn,
                    text(hunk_counter).size(12),
                    next_btn,
                    hunks_btn,
                    merge_btn,
                    Space::new().width(Length::Fill),
                    text("Save Patch:")
                        .size(11)
                        .color(theme::muted_text_color(mode)),
                    with_tooltip(
                        mode,
                        button(text(PatchFormat::Bps.button_label()).size(12))
                            .style(move |_, s| theme::pill_button(mode, false, s))
                            .on_press(Message::RequestExportPatch(PatchFormat::Bps)),
                        PatchFormat::Bps.description(),
                        tooltip::Position::Bottom,
                    ),
                    with_tooltip(
                        mode,
                        button(text(PatchFormat::Ips.button_label()).size(12))
                            .style(move |_, s| theme::pill_button(mode, false, s))
                            .on_press(Message::RequestExportPatch(PatchFormat::Ips)),
                        PatchFormat::Ips.description(),
                        tooltip::Position::Bottom,
                    ),
                    with_tooltip(
                        mode,
                        button(text(PatchFormat::UnifiedHex.button_label()).size(12))
                            .style(move |_, s| theme::pill_button(mode, false, s))
                            .on_press(Message::RequestExportPatch(PatchFormat::UnifiedHex)),
                        PatchFormat::UnifiedHex.description(),
                        tooltip::Position::Bottom,
                    ),
                    button(text("Close").size(12))
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::CloseDiff),
                ]
                .spacing(6)
                .align_y(Alignment::Center),
            )
            .padding([4, 8])
            .style(move |_| theme::toolbar_panel(mode))
            .into(),
        )
    }

    fn view_active_bar(&self) -> Option<Element<'_, Message>> {
        let mode = self.theme_mode;
        match self.active_bar {
            ActiveBar::None => None,
            ActiveBar::Patch => {
                let source_label = if self.diff.as_ref().is_some_and(|d| !d.is_unsaved_diff) {
                    "Patch (Active Diff):"
                } else {
                    "Patch (Unsaved Edits):"
                };
                let can_export = self.diff.is_some() || self.doc.is_dirty();
                let mut bps_btn = button(text("Export BPS (Verified)").size(12))
                    .style(move |_, s| theme::pill_button(mode, false, s));
                let mut ips_btn = button(text("Export IPS (Legacy <=16M)").size(12))
                    .style(move |_, s| theme::pill_button(mode, false, s));
                let mut hex_btn = button(text("Export Hex Text").size(12))
                    .style(move |_, s| theme::pill_button(mode, false, s));
                if can_export {
                    bps_btn = bps_btn.on_press(Message::RequestExportPatch(PatchFormat::Bps));
                    ips_btn = ips_btn.on_press(Message::RequestExportPatch(PatchFormat::Ips));
                    hex_btn =
                        hex_btn.on_press(Message::RequestExportPatch(PatchFormat::UnifiedHex));
                }
                let mut apply_btn = button(text("Apply Patch...").size(12))
                    .style(move |_, s| theme::pill_button(mode, false, s));
                if !self.doc.read_only() {
                    apply_btn = apply_btn.on_press(Message::RequestImportPatch);
                }

                let mut items = row![
                    text(source_label).size(13),
                    with_tooltip(
                        mode,
                        bps_btn,
                        PatchFormat::Bps.description(),
                        tooltip::Position::Bottom,
                    ),
                    with_tooltip(
                        mode,
                        ips_btn,
                        PatchFormat::Ips.description(),
                        tooltip::Position::Bottom,
                    ),
                    with_tooltip(
                        mode,
                        hex_btn,
                        PatchFormat::UnifiedHex.description(),
                        tooltip::Position::Bottom,
                    ),
                    with_tooltip(
                        mode,
                        apply_btn,
                        "Apply a saved .bps, .ips, or .hexpatch file onto the current document as a single undoable edit.",
                        tooltip::Position::Bottom,
                    ),
                ]
                .spacing(6)
                .align_y(Alignment::Center);

                if self.doc.is_dirty() && self.diff.is_none() {
                    items = items.push(
                        button(text("Diff Unsaved").size(12))
                            .style(move |_, s| theme::pill_button(mode, false, s))
                            .on_press(Message::OpenUnsavedDiff),
                    );
                }
                items = items.push(Space::new().width(Length::Fill)).push(
                    button(text("Close").size(12))
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::ToggleBar(ActiveBar::Patch)),
                );

                let legend = text(
                    "BPS: recommended verified patch (any size, inserts/deletes)  |  IPS: legacy <=16 MiB overwrites (no checksum)  |  Hex: readable text diff",
                )
                .size(11)
                .color(theme::muted_text_color(mode));

                Some(
                    container(column![items, legend].spacing(4))
                        .padding([4, 8])
                        .style(move |_| theme::toolbar_panel(mode))
                        .into(),
                )
            }
            ActiveBar::GoTo => {
                let placeholder = if self.base_address != 0 {
                    format!(
                        "0x100, @0x{:X}, or 0x0..0x40",
                        self.base_address.saturating_add(0x100)
                    )
                } else {
                    "0x100, 0x10..0x40, or 0x10 +64".to_owned()
                };
                Some(
                    container(
                        row![
                            text("Go to offset / range:").size(13),
                            text_input(&placeholder, &self.goto_input)
                                .id(Id::new(GOTO_INPUT_ID))
                                .on_input(Message::GoToInputChanged)
                                .on_submit(Message::SubmitGoTo)
                                .width(Length::Fixed(240.0))
                                .size(13),
                            button(text("Jump").size(12))
                                .style(move |_, s| theme::accent_button(mode, s))
                                .on_press(Message::SubmitGoTo),
                            button(text("Close").size(12))
                                .style(move |_, s| theme::pill_button(mode, false, s))
                                .on_press(Message::ToggleBar(ActiveBar::GoTo)),
                        ]
                        .spacing(8)
                        .align_y(Alignment::Center),
                    )
                    .padding([4, 8])
                    .style(move |_| theme::toolbar_panel(mode))
                    .into(),
                )
            }
            ActiveBar::SelectRange => {
                let second_placeholder = if self.select_by_end {
                    "End offset (0x1FF)"
                } else {
                    "Length (256 or 0x100)"
                };
                Some(
                    container(
                        row![
                            text("Select Block").size(13),
                            text("Start:").size(12),
                            text_input("0x0 or @base", &self.select_start_input)
                                .on_input(Message::SelectStartInputChanged)
                                .on_submit(Message::SubmitSelectRange)
                                .width(Length::Fixed(130.0))
                                .size(12),
                            button(
                                text(if self.select_by_end {
                                    "End (incl.)"
                                } else {
                                    "Length"
                                })
                                .size(12),
                            )
                            .padding([3, 8])
                            .style(move |_, s| theme::pill_button(mode, self.select_by_end, s))
                            .on_press(Message::ToggleSelectByEnd),
                            text_input(second_placeholder, &self.select_len_input)
                                .id(Id::new(SELECT_LEN_INPUT_ID))
                                .on_input(Message::SelectLenInputChanged)
                                .on_submit(Message::SubmitSelectRange)
                                .width(Length::Fixed(150.0))
                                .size(12),
                            button(text("Select").size(12))
                                .style(move |_, s| theme::accent_button(mode, s))
                                .on_press(Message::SubmitSelectRange),
                            button(text("Close").size(12))
                                .style(move |_, s| theme::pill_button(mode, false, s))
                                .on_press(Message::ToggleBar(ActiveBar::SelectRange)),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    )
                    .padding([4, 8])
                    .style(move |_| theme::toolbar_panel(mode))
                    .into(),
                )
            }
            ActiveBar::Search => {
                let mode_btn = button(
                    text(match self.search_mode {
                        SearchMode::Hex => "Hex",
                        SearchMode::Utf8 => "UTF-8",
                        SearchMode::Utf16 => "UTF-16",
                        SearchMode::Number(_) => "Num",
                        SearchMode::Regex => "Regex",
                    })
                    .size(12),
                )
                .style(move |_, s| {
                    theme::pill_button(
                        mode,
                        matches!(self.search_mode, SearchMode::Hex | SearchMode::Regex),
                        s,
                    )
                })
                .on_press(Message::ToggleSearchMode);

                let case_btn = button(
                    text(if self.search_case_sensitive {
                        "Aa"
                    } else {
                        "aa"
                    })
                    .size(12),
                )
                .style(move |_, s| theme::pill_button(mode, self.search_case_sensitive, s))
                .on_press(Message::ToggleCaseSensitive);

                let busy = self.active_cancel.is_some();
                let mut prev_btn = button(text("Prev").size(12))
                    .style(move |_, s| theme::pill_button(mode, false, s));
                let mut find_all_btn = button(text("Find All").size(12))
                    .style(move |_, s| theme::pill_button(mode, false, s));
                if !busy {
                    prev_btn = prev_btn.on_press(Message::StartSearch(SearchDirection::Backward));
                    find_all_btn = find_all_btn.on_press(Message::StartFindAll);
                }
                let next_btn = if busy {
                    button(text("Cancel").size(12))
                        .style(move |_, s| theme::accent_button(mode, s))
                        .on_press(Message::CancelActiveOp)
                } else {
                    button(text("Next").size(12))
                        .style(move |_, s| theme::accent_button(mode, s))
                        .on_press(Message::StartSearch(SearchDirection::Forward))
                };

                let mut replace_one_btn = button(text("Replace").size(12))
                    .style(move |_, s| theme::pill_button(mode, false, s));
                let mut replace_all_btn = button(text("Replace All").size(12))
                    .style(move |_, s| theme::pill_button(mode, false, s));
                if !self.doc.read_only() && !busy {
                    replace_one_btn = replace_one_btn.on_press(Message::ReplaceCurrent);
                    replace_all_btn = replace_all_btn.on_press(Message::StartReplaceAll);
                }

                let find_ph = match self.search_mode {
                    SearchMode::Hex => "89 50 ?? 47",
                    SearchMode::Utf8 => "UTF-8 text",
                    SearchMode::Utf16 => "UTF-16 text",
                    SearchMode::Number(_) => "42 or 0x2A or 3.5",
                    SearchMode::Regex => r"\x89PNG.{4}[A-Z]+",
                };

                let mut find_row = row![text("Find:").size(13), mode_btn]
                    .spacing(6)
                    .align_y(Alignment::Center);
                if let SearchMode::Number(kind) = self.search_mode {
                    find_row = find_row.push(
                        pick_list(
                            TypedSearchKind::ALL,
                            Some(kind),
                            Message::SetTypedSearchKind,
                        )
                        .text_size(12)
                        .padding([3, 8])
                        .style(move |_, s| theme::pick_list_style(mode, s))
                        .menu_style(move |_| theme::pick_list_menu_style(mode)),
                    );
                } else {
                    find_row = find_row.push(case_btn);
                }
                find_row = find_row
                    .push(
                        text_input(find_ph, &self.search_input)
                            .id(Id::new(SEARCH_INPUT_ID))
                            .on_input(Message::SearchInputChanged)
                            .on_submit(Message::StartSearch(if self.shift_held {
                                SearchDirection::Backward
                            } else {
                                SearchDirection::Forward
                            }))
                            .width(Length::Fixed(220.0))
                            .size(13),
                    )
                    .push(prev_btn)
                    .push(next_btn)
                    .push(find_all_btn)
                    .push(
                        button(text("Close").size(12))
                            .style(move |_, s| theme::pill_button(mode, false, s))
                            .on_press(Message::ToggleBar(ActiveBar::Search)),
                    );

                let replace_ph = match self.search_mode {
                    SearchMode::Hex => "AA BB CC",
                    SearchMode::Utf8 | SearchMode::Regex => "replacement text",
                    SearchMode::Utf16 => "UTF-16 replacement",
                    SearchMode::Number(_) => "numeric replacement",
                };
                let replace_row = row![
                    text("Replace:").size(13),
                    text_input(replace_ph, &self.replace_input)
                        .on_input(Message::ReplaceInputChanged)
                        .on_submit(Message::ReplaceCurrent)
                        .width(Length::Fixed(240.0))
                        .size(13),
                    replace_one_btn,
                    replace_all_btn,
                ]
                .spacing(6)
                .align_y(Alignment::Center);

                Some(
                    container(column![find_row, replace_row].spacing(4))
                        .padding([4, 8])
                        .style(move |_| theme::toolbar_panel(mode))
                        .into(),
                )
            }
            ActiveBar::Bookmarks => {
                let target_label = if let Some((a, b)) = self.selection {
                    let s = a.min(b);
                    let e = a.max(b);
                    let len = e.saturating_sub(s).saturating_add(1);
                    if len > 1 {
                        format!("Bookmark @ 0x{s:X}..0x{e:X} ({len} B):")
                    } else {
                        format!("Bookmark @ 0x{s:X}:")
                    }
                } else {
                    format!("Bookmark @ 0x{:X}:", self.cursor)
                };
                let mut bm_row = row![
                    text(target_label).size(13),
                    text_input("Label", &self.bookmark_input)
                        .id(Id::new(BOOKMARK_INPUT_ID))
                        .on_input(Message::BookmarkInputChanged)
                        .on_submit(Message::AddBookmark)
                        .width(Length::Fixed(180.0))
                        .size(13),
                ]
                .spacing(6)
                .align_y(Alignment::Center);
                for color in BookmarkColor::ALL {
                    let active = self.bookmark_color == *color;
                    let [r, g, b] = color.marker_rgb();
                    bm_row = bm_row.push(
                        button(
                            row![
                                container(
                                    Space::new()
                                        .width(Length::Fixed(8.0))
                                        .height(Length::Fixed(8.0))
                                )
                                .style(move |_| container::Style {
                                    background: Some(Background::Color(Color::from_rgb8(r, g, b))),
                                    border: Border {
                                        radius: 4.0.into(),
                                        ..Border::default()
                                    },
                                    ..container::Style::default()
                                }),
                                text(color.label()).size(11),
                            ]
                            .spacing(4)
                            .align_y(Alignment::Center),
                        )
                        .padding([2, 6])
                        .style(move |_, s| theme::pill_button(mode, active, s))
                        .on_press(Message::SetBookmarkColor(*color)),
                    );
                }
                bm_row = bm_row
                    .push(
                        button(text("Save").size(12))
                            .style(move |_, s| theme::accent_button(mode, s))
                            .on_press(Message::AddBookmark),
                    )
                    .push(
                        button(text("Close").size(12))
                            .style(move |_, s| theme::pill_button(mode, false, s))
                            .on_press(Message::ToggleBar(ActiveBar::Bookmarks)),
                    );
                Some(
                    container(bm_row)
                        .padding([4, 8])
                        .style(move |_| theme::toolbar_panel(mode))
                        .into(),
                )
            }
            ActiveBar::Transform => {
                let writable = !self.doc.read_only();
                let is_insert = self.fill_mode == FillModeChoice::InsertBlock;
                let fill_btn = button(text("Fill Sel").size(12))
                    .style(move |_, s| theme::pill_button(mode, !is_insert, s))
                    .on_press(Message::SetFillMode(FillModeChoice::FillSelection));
                let ins_btn = button(text("Insert").size(12))
                    .style(move |_, s| theme::pill_button(mode, is_insert, s))
                    .on_press(Message::SetFillMode(FillModeChoice::InsertBlock));
                let pat_kind_btn = button(
                    text(match self.fill_pattern_kind {
                        FillPatternKind::Hex => "Hex",
                        FillPatternKind::Incrementing => "Inc(start,step)",
                    })
                    .size(12),
                )
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::ToggleFillPatternKind);

                let pat_ph = match self.fill_pattern_kind {
                    FillPatternKind::Hex => "00 or DE AD BE EF",
                    FillPatternKind::Incrementing => "0x00, 1",
                };
                let mut apply_fill_btn =
                    button(text("Apply").size(12)).style(move |_, s| theme::accent_button(mode, s));
                if writable {
                    apply_fill_btn = apply_fill_btn.on_press(Message::ApplyFillOrInsert);
                }

                let mut fill_row = row![
                    fill_btn,
                    ins_btn,
                    pat_kind_btn,
                    text_input(pat_ph, &self.fill_pattern_input)
                        .id(Id::new(TRANSFORM_INPUT_ID))
                        .on_input(Message::FillPatternInputChanged)
                        .on_submit(Message::ApplyFillOrInsert)
                        .width(Length::Fixed(180.0))
                        .size(13),
                ]
                .spacing(6)
                .align_y(Alignment::Center);
                if is_insert {
                    fill_row = fill_row.push(text("Count:").size(12)).push(
                        text_input("16", &self.fill_count_input)
                            .on_input(Message::FillCountInputChanged)
                            .on_submit(Message::ApplyFillOrInsert)
                            .width(Length::Fixed(80.0))
                            .size(13),
                    );
                }
                fill_row = fill_row.push(apply_fill_btn).push(
                    button(text("Close").size(12))
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::ToggleBar(ActiveBar::Transform)),
                );

                let mut apply_tx_btn = button(text("Apply Op").size(12))
                    .style(move |_, s| theme::accent_button(mode, s));
                if writable {
                    apply_tx_btn = apply_tx_btn.on_press(Message::ApplyTransform);
                }
                let mut tx_row = row![
                    text("Transform:").size(13),
                    pick_list(
                        TransformChoice::ALL,
                        Some(self.transform_choice),
                        Message::SetTransformChoice,
                    )
                    .text_size(12)
                    .padding([3, 8])
                    .style(move |_, s| theme::pick_list_style(mode, s))
                    .menu_style(move |_| theme::pick_list_menu_style(mode)),
                ]
                .spacing(6)
                .align_y(Alignment::Center);
                if self.transform_choice.needs_param() {
                    let param_ph = if self.transform_choice == TransformChoice::Xor {
                        "FF or DE AD"
                    } else {
                        "0x01 or 3"
                    };
                    tx_row = tx_row.push(
                        text_input(param_ph, &self.transform_param_input)
                            .on_input(Message::TransformParamChanged)
                            .on_submit(Message::ApplyTransform)
                            .width(Length::Fixed(140.0))
                            .size(13),
                    );
                }
                tx_row = tx_row.push(apply_tx_btn);

                Some(
                    container(column![fill_row, tx_row].spacing(4))
                        .padding([4, 8])
                        .style(move |_| theme::toolbar_panel(mode))
                        .into(),
                )
            }
            ActiveBar::Strings => {
                let busy = self.active_cancel.is_some();
                let extract_btn = if busy {
                    button(text("Cancel").size(12))
                        .style(move |_, s| theme::accent_button(mode, s))
                        .on_press(Message::CancelActiveOp)
                } else {
                    button(text("Extract").size(12))
                        .style(move |_, s| theme::accent_button(mode, s))
                        .on_press(Message::StartExtractStrings)
                };
                Some(
                    container(
                        row![
                            text("Strings min:").size(13),
                            text_input("4", &self.strings_min_len)
                                .on_input(Message::StringsMinLenChanged)
                                .on_submit(Message::StartExtractStrings)
                                .width(Length::Fixed(52.0))
                                .size(13),
                            button(text("ASCII").size(12))
                                .style(move |_, s| theme::pill_button(mode, self.strings_ascii, s))
                                .on_press(Message::ToggleStringsEncoding(StringEncoding::Ascii)),
                            button(text("UTF-16LE").size(12))
                                .style(move |_, s| {
                                    theme::pill_button(mode, self.strings_utf16_le, s)
                                })
                                .on_press(Message::ToggleStringsEncoding(StringEncoding::Utf16Le)),
                            button(text("UTF-16BE").size(12))
                                .style(move |_, s| {
                                    theme::pill_button(mode, self.strings_utf16_be, s)
                                })
                                .on_press(Message::ToggleStringsEncoding(StringEncoding::Utf16Be)),
                            extract_btn,
                            button(text("Close").size(12))
                                .style(move |_, s| theme::pill_button(mode, false, s))
                                .on_press(Message::ToggleBar(ActiveBar::Strings)),
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    )
                    .padding([4, 8])
                    .style(move |_| theme::toolbar_panel(mode))
                    .into(),
                )
            }
            ActiveBar::CustomCrc => {
                let busy = self.active_cancel.is_some();
                let compute_btn = if busy {
                    button(text("Cancel").size(12))
                        .style(move |_, s| theme::pill_button(mode, true, s))
                        .on_press(Message::CancelActiveOp)
                } else {
                    button(text("Compute").size(12))
                        .style(move |_, s| theme::accent_button(mode, s))
                        .on_press(Message::ComputeCustomCrc)
                };
                let row1 = row![
                    text("CRC:").size(13),
                    pick_list(
                        CrcPresetChoice::ALL,
                        Some(self.crc_preset),
                        Message::SelectCrcPreset,
                    )
                    .text_size(12)
                    .padding([3, 8])
                    .style(move |_, s| theme::pick_list_style(mode, s))
                    .menu_style(move |_| theme::pick_list_menu_style(mode)),
                    text("W:").size(12),
                    text_input("32", &self.crc_width)
                        .on_input(Message::CrcWidthChanged)
                        .on_submit(Message::ComputeCustomCrc)
                        .width(Length::Fixed(42.0))
                        .size(12),
                    text("Poly:").size(12),
                    text_input("0x04C11DB7", &self.crc_poly)
                        .on_input(Message::CrcPolyChanged)
                        .on_submit(Message::ComputeCustomCrc)
                        .width(Length::Fixed(130.0))
                        .size(12),
                    button(text(if self.crc_refin { "RefIn" } else { "NoRefIn" }).size(11))
                        .style(move |_, s| theme::pill_button(mode, self.crc_refin, s))
                        .on_press(Message::ToggleCrcRefIn),
                    button(
                        text(if self.crc_refout {
                            "RefOut"
                        } else {
                            "NoRefOut"
                        })
                        .size(11)
                    )
                    .style(move |_, s| theme::pill_button(mode, self.crc_refout, s))
                    .on_press(Message::ToggleCrcRefOut),
                    button(text("Close").size(12))
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::ToggleBar(ActiveBar::CustomCrc)),
                ]
                .spacing(6)
                .align_y(Alignment::Center);

                let result_text = self.crc_result.as_deref().unwrap_or("-");
                let row2 = row![
                    text("Init:").size(12),
                    text_input("0xFFFFFFFF", &self.crc_init)
                        .on_input(Message::CrcInitChanged)
                        .on_submit(Message::ComputeCustomCrc)
                        .width(Length::Fixed(130.0))
                        .size(12),
                    text("XorOut:").size(12),
                    text_input("0xFFFFFFFF", &self.crc_xorout)
                        .on_input(Message::CrcXorOutChanged)
                        .on_submit(Message::ComputeCustomCrc)
                        .width(Length::Fixed(130.0))
                        .size(12),
                    compute_btn,
                    text(format!("Result: {result_text}")).size(12),
                ]
                .spacing(6)
                .align_y(Alignment::Center);

                Some(
                    container(column![row1, row2].spacing(4))
                        .padding([4, 8])
                        .style(move |_| theme::toolbar_panel(mode))
                        .into(),
                )
            }
            ActiveBar::BaseAddress => Some(
                container(
                    row![
                        text("Base VA:").size(13),
                        text_input("0x0 (hex or decimal)", &self.base_address_input)
                            .id(Id::new(BASE_ADDR_INPUT_ID))
                            .on_input(Message::BaseAddressInputChanged)
                            .on_submit(Message::ApplyBaseAddress)
                            .width(Length::Fixed(180.0)),
                        button(text("Apply").size(12))
                            .style(move |_, s| theme::accent_button(mode, s))
                            .on_press(Message::ApplyBaseAddress),
                        button(text("Reset (0)").size(12))
                            .style(move |_, s| theme::pill_button(mode, false, s))
                            .on_press(Message::ResetBaseAddress),
                        button(text("x").size(12))
                            .style(move |_, s| theme::pill_button(mode, false, s))
                            .on_press(Message::ToggleBar(ActiveBar::BaseAddress)),
                    ]
                    .spacing(6)
                    .align_y(Alignment::Center),
                )
                .padding([4, 8])
                .style(move |_| theme::toolbar_panel(mode))
                .into(),
            ),
            ActiveBar::FileTools => {
                let busy = self.active_cancel.is_some();
                let mut split_btn = button(text("Split File...").size(12))
                    .style(move |_, s| theme::accent_button(mode, s));
                let mut concat_btn = button(text("Concatenate Files...").size(12))
                    .style(move |_, s| theme::pill_button(mode, false, s));
                if !busy {
                    split_btn = split_btn.on_press(Message::RequestSplitFile);
                    concat_btn = concat_btn.on_press(Message::RequestConcatFiles);
                }
                let mut save_sel_btn = button(text("Save Selection...").size(12))
                    .style(move |_, s| theme::pill_button(mode, false, s));
                if !busy && self.selection.is_some() {
                    save_sel_btn = save_sel_btn.on_press(Message::RequestSaveSelection);
                }
                let mut file_row = row![
                    text("Chunk Size:").size(13),
                    text_input("65536 or 1M", &self.split_chunk_input)
                        .on_input(Message::SplitChunkSizeChanged)
                        .on_submit(Message::RequestSplitFile)
                        .width(Length::Fixed(130.0)),
                    split_btn,
                    concat_btn,
                    save_sel_btn,
                ]
                .spacing(6)
                .align_y(Alignment::Center);
                if busy {
                    file_row = file_row.push(
                        button(text("Cancel").size(12))
                            .style(move |_, s| theme::pill_button(mode, true, s))
                            .on_press(Message::CancelActiveOp),
                    );
                }
                file_row = file_row.push(
                    button(text("x").size(12))
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::ToggleBar(ActiveBar::FileTools)),
                );
                Some(
                    container(file_row)
                        .padding([4, 8])
                        .style(move |_| theme::toolbar_panel(mode))
                        .into(),
                )
            }
        }
    }

    fn view_sidebar(&self) -> Element<'_, Message> {
        let mode = self.theme_mode;
        let bytes = self.doc.read_vec(self.cursor, 16).unwrap_or_default();
        let vals = DataInspector::decode(&bytes, self.endianness);
        let writable = !self.doc.read_only();

        let file_stats_active = self.file_stats_requested && self.selection.is_none();
        let inspector_header = row![
            text("Data Inspector").size(14),
            Space::new().width(Length::Fill),
            button(text("Stats").size(11))
                .style(move |_, s| theme::pill_button(mode, file_stats_active, s))
                .on_press(if file_stats_active {
                    Message::ClearFileStats
                } else {
                    Message::ComputeFileStats
                }),
            Space::new().width(4),
            button(text(self.endianness.label()).size(11))
                .style(move |_, s| theme::pill_button(mode, self.endianness == Endianness::Big, s))
                .on_press(Message::ToggleEndianness),
        ]
        .align_y(Alignment::Center);

        let inspector_rows = column![
            inspector_bits_row(mode, vals.u8_val, writable),
            editable_inspector_row(
                mode,
                InspectorField::U8,
                fmt_opt(vals.u8_val),
                vals.u8_val.map(|v| v.to_string()),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::I8,
                fmt_opt(vals.i8_val),
                vals.i8_val.map(|v| v.to_string()),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::U16,
                fmt_opt(vals.u16_val),
                vals.u16_val.map(|v| v.to_string()),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::I16,
                fmt_opt(vals.i16_val),
                vals.i16_val.map(|v| v.to_string()),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row_with_follow(
                mode,
                InspectorField::U32,
                fmt_opt(vals.u32_val),
                vals.u32_val.map(|v| v.to_string()),
                writable,
                self.inspector_edit.as_ref(),
                vals.u32_val.and_then(|v| {
                    self.resolve_pointer_target(u64::from(v))
                        .ok()
                        .map(|(target, _)| {
                            (
                                target,
                                Message::FollowPointer {
                                    offset: self.cursor,
                                    width: PointerWidth::U32,
                                },
                            )
                        })
                }),
            ),
            editable_inspector_row(
                mode,
                InspectorField::I32,
                fmt_opt(vals.i32_val),
                vals.i32_val.map(|v| v.to_string()),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row_with_follow(
                mode,
                InspectorField::U64,
                fmt_opt(vals.u64_val),
                vals.u64_val.map(|v| v.to_string()),
                writable,
                self.inspector_edit.as_ref(),
                vals.u64_val.and_then(|v| {
                    self.resolve_pointer_target(v).ok().map(|(target, _)| {
                        (
                            target,
                            Message::FollowPointer {
                                offset: self.cursor,
                                width: PointerWidth::U64,
                            },
                        )
                    })
                }),
            ),
            editable_inspector_row(
                mode,
                InspectorField::I64,
                fmt_opt(vals.i64_val),
                vals.i64_val.map(|v| v.to_string()),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::F16,
                vals.f16_val
                    .map(fmt_f32_display)
                    .unwrap_or_else(|| "-".to_owned()),
                vals.f16_val.map(|v| v.to_string()),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::F32,
                vals.f32_val
                    .map(fmt_f32_display)
                    .unwrap_or_else(|| "-".to_owned()),
                vals.f32_val.map(|v| v.to_string()),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::F64,
                vals.f64_val
                    .map(fmt_f64_display)
                    .unwrap_or_else(|| "-".to_owned()),
                vals.f64_val.map(|v| v.to_string()),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::Utf8,
                vals.utf8_char
                    .map(format_display_char)
                    .unwrap_or_else(|| "-".to_owned()),
                (self.cursor <= self.doc.len()).then(|| {
                    vals.utf8_char
                        .filter(|c| !c.is_control())
                        .map(|c| c.to_string())
                        .unwrap_or_default()
                }),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::Utf16,
                vals.utf16_char.clone().unwrap_or_else(|| "-".to_owned()),
                (self.cursor < self.doc.len()).then(|| {
                    vals.utf16_scalar
                        .filter(|c| !c.is_control() && *c != '\u{FFFD}')
                        .map(|c| c.to_string())
                        .unwrap_or_default()
                }),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::Uleb128,
                vals.uleb128
                    .map(|(v, n)| format!("{v} ({n}B)"))
                    .unwrap_or_else(|| "-".to_owned()),
                vals.uleb128
                    .map(|(v, _)| v.to_string())
                    .or_else(|| (!bytes.is_empty()).then(String::new)),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::Sleb128,
                vals.sleb128
                    .map(|(v, n)| format!("{v} ({n}B)"))
                    .unwrap_or_else(|| "-".to_owned()),
                vals.sleb128
                    .map(|(v, _)| v.to_string())
                    .or_else(|| (!bytes.is_empty()).then(String::new)),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::UnixTime32,
                vals.unix_time32.clone().unwrap_or_else(|| "-".to_owned()),
                vals.unix_time32
                    .clone()
                    .or_else(|| (bytes.len() >= 4).then(String::new)),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::UnixTime64,
                vals.unix_time64.clone().unwrap_or_else(|| "-".to_owned()),
                vals.unix_time64
                    .clone()
                    .or_else(|| (bytes.len() >= 8).then(String::new)),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::UnixTimeMs,
                vals.unix_time_ms.clone().unwrap_or_else(|| "-".to_owned()),
                vals.unix_time_ms
                    .clone()
                    .or_else(|| (bytes.len() >= 8).then(String::new)),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::FileTime,
                vals.filetime.clone().unwrap_or_else(|| "-".to_owned()),
                vals.filetime
                    .clone()
                    .or_else(|| (bytes.len() >= 8).then(String::new)),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::DosDateTime,
                vals.dos_datetime.clone().unwrap_or_else(|| "-".to_owned()),
                vals.dos_datetime
                    .clone()
                    .or_else(|| (bytes.len() >= 4).then(String::new)),
                writable,
                self.inspector_edit.as_ref(),
            ),
            editable_inspector_row(
                mode,
                InspectorField::Uuid,
                vals.uuid.clone().unwrap_or_else(|| "-".to_owned()),
                vals.uuid.clone(),
                writable,
                self.inspector_edit.as_ref(),
            ),
            rgb_inspector_row(mode, vals.rgb8, writable, self.inspector_edit.as_ref(),),
            rgba_inspector_row(mode, vals.rgba8, writable, self.inspector_edit.as_ref(),),
        ]
        .spacing(2);

        let mut sidebar_col = column![
            inspector_header,
            container(scrollable(inspector_rows).height(Length::Shrink))
                .padding(6)
                .width(Length::Fill)
                .max_height(265.0)
                .style(move |_| theme::panel_card(mode)),
        ]
        .spacing(4);

        if self.selection.is_some() || self.file_stats_requested {
            let stats_body: Element<'_, Message> =
                if let Some((_, _, _, stats)) = &self.selection_stats {
                    let full_md5 = stats.md5_hex();
                    let full_sha1 = stats.sha1_hex();
                    let full_sha256 = stats.sha256_hex();
                    let full_sha512 = stats.sha512_hex();
                    let full_blake3 = stats.blake3_hex();
                    let minmax = match (stats.min_byte, stats.max_byte) {
                        (Some(lo), Some(hi)) => {
                            format!("0x{lo:02X}..0x{hi:02X} (avg {:.1})", stats.mean)
                        }
                        _ => "-".to_owned(),
                    };
                    let hist_caption = if let Some(bin) = self.histogram_hover {
                        format_bin_summary(bin, stats.byte_counts[bin as usize], stats.len)
                    } else if let Some((pk_bin, pk_cnt)) = peak_byte(&stats.byte_counts) {
                        format!("Peak {}", format_bin_summary(pk_bin, pk_cnt, stats.len))
                    } else {
                        "Empty".to_owned()
                    };
                    let scale_label = if self.histogram_log_scale {
                        "Log"
                    } else {
                        "Lin"
                    };
                    column![
                        digest_copy_row(
                            mode,
                            "CRC32",
                            format!("0x{:08X}", stats.crc32),
                            DigestKind::Crc32,
                        ),
                        digest_copy_row(
                            mode,
                            "CRC32C",
                            format!("0x{:08X}", stats.crc32c),
                            DigestKind::Crc32c,
                        ),
                        digest_copy_row(
                            mode,
                            "CRC16",
                            format!("0x{:04X}", stats.crc16_ccitt),
                            DigestKind::Crc16,
                        ),
                        digest_copy_row(
                            mode,
                            "CRC64",
                            format!("0x{:016X}", stats.crc64_xz),
                            DigestKind::Crc64,
                        ),
                        digest_copy_row(
                            mode,
                            "Adler32",
                            format!("0x{:08X}", stats.adler32),
                            DigestKind::Adler32,
                        ),
                        digest_copy_row(
                            mode,
                            "MD5",
                            format!("{}...{}", &full_md5[..10], &full_md5[22..]),
                            DigestKind::Md5,
                        ),
                        digest_copy_row(
                            mode,
                            "SHA-1",
                            format!("{}...{}", &full_sha1[..10], &full_sha1[30..]),
                            DigestKind::Sha1,
                        ),
                        digest_copy_row(
                            mode,
                            "SHA-256",
                            format!("{}...{}", &full_sha256[..12], &full_sha256[52..]),
                            DigestKind::Sha256,
                        ),
                        digest_copy_row(
                            mode,
                            "SHA-512",
                            format!("{}...{}", &full_sha512[..12], &full_sha512[116..]),
                            DigestKind::Sha512,
                        ),
                        digest_copy_row(
                            mode,
                            "BLAKE3",
                            format!("{}...{}", &full_blake3[..12], &full_blake3[52..]),
                            DigestKind::Blake3,
                        ),
                        inspector_line("Range", &minmax),
                        inspector_line(
                            "Entropy",
                            &format!(
                                "{:.3} b/B ({} zero, {} asc)",
                                stats.entropy, stats.zero_count, stats.printable_ascii_count
                            ),
                        ),
                        Space::new().height(4),
                        row![
                            text("Byte Histogram").size(11),
                            Space::new().width(Length::Fill),
                            button(text(scale_label).size(10))
                                .padding([1, 5])
                                .style(move |_, s| {
                                    theme::pill_button(mode, self.histogram_log_scale, s)
                                })
                                .on_press(Message::ToggleHistogramScale),
                        ]
                        .align_y(Alignment::Center),
                        text(hist_caption)
                            .size(10)
                            .color(theme::muted_text_color(mode)),
                        canvas(ByteHistogramCanvas {
                            counts: &stats.byte_counts,
                            log_scale: self.histogram_log_scale,
                            hovered_bin: self.histogram_hover,
                            palette: GridPalette::for_mode(mode),
                            on_hover: Box::new(Message::HistogramHovered),
                        })
                        .width(Length::Fill)
                        .height(Length::Fixed(58.0)),
                    ]
                    .spacing(2)
                    .into()
                } else {
                    text(
                        self.stats_notice
                            .as_deref()
                            .unwrap_or("Computing checksums..."),
                    )
                    .size(11)
                    .into()
                };

            let stats_header: Element<'_, Message> = if self.selection.is_some() {
                text("Selection Stats").size(14).into()
            } else {
                row![
                    text("File Stats").size(14),
                    Space::new().width(Length::Fill),
                    button(text("x").size(10))
                        .padding([1, 5])
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::ClearFileStats),
                ]
                .align_y(Alignment::Center)
                .into()
            };

            sidebar_col = sidebar_col
                .push(Space::new().height(4))
                .push(stats_header)
                .push(
                    container(scrollable(stats_body).height(Length::Shrink))
                        .padding(6)
                        .width(Length::Fill)
                        .max_height(225.0)
                        .style(move |_| theme::panel_card(mode)),
                );
        }

        if !self.bookmarks.is_empty() {
            let mut bm_rows = column![].spacing(2);
            for bm in &self.bookmarks {
                let off = bm.offset;
                let len = bm.length.max(1);
                let [r, g, b] = bm.color.marker_rgb();
                let addr_label = if len > 1 {
                    format!("0x{off:X} ({len}B)  {}", bm.label)
                } else {
                    format!("0x{off:X}  {}", bm.label)
                };
                bm_rows = bm_rows.push(
                    row![
                        container(
                            Space::new()
                                .width(Length::Fixed(8.0))
                                .height(Length::Fixed(8.0))
                        )
                        .style(move |_| container::Style {
                            background: Some(Background::Color(Color::from_rgb8(r, g, b))),
                            border: Border {
                                radius: 4.0.into(),
                                ..Border::default()
                            },
                            ..container::Style::default()
                        }),
                        button(text(addr_label).size(11))
                            .padding([1, 4])
                            .width(Length::Fill)
                            .style(move |_, s| {
                                theme::subtle_button(mode, self.cursor == off, s)
                            })
                            .on_press(Message::JumpBookmark(off)),
                        button(text("x").size(11))
                            .padding([1, 5])
                            .style(move |_, s| theme::subtle_button(mode, false, s))
                            .on_press(Message::RemoveBookmark(off)),
                    ]
                    .spacing(4)
                    .align_y(Alignment::Center),
                );
            }
            sidebar_col = sidebar_col
                .push(Space::new().height(4))
                .push(text(format!("Bookmarks ({})", self.bookmarks.len())).size(14))
                .push(
                    container(scrollable(bm_rows).height(Length::Shrink))
                        .padding(5)
                        .width(Length::Fill)
                        .max_height(120.0)
                        .style(move |_| theme::panel_card(mode)),
                );
        }

        let active_chain: HashSet<u64> = self
            .parsed
            .node_path_at(self.cursor)
            .into_iter()
            .map(|n| n.id)
            .collect();
        let active_node_id = self.parsed.deepest_node_at(self.cursor);
        let parser_choices =
            ParserChoice::choices_with_schemas(&self.schema_registry, &self.builtin_schemas);
        let mut tree_header = column![
            row![
                text("Structure").size(14),
                text(format!("({})", self.parsed.format_label))
                    .size(12)
                    .color(theme::muted_text_color(mode)),
                Space::new().width(Length::Fill),
                text(format!("{} nodes", self.parsed.total_loaded_nodes()))
                    .size(11)
                    .color(theme::muted_text_color(mode)),
                with_tooltip(
                    mode,
                    button(text("Schemas...").size(11))
                        .padding([2, 6])
                        .style(move |_, s| theme::pill_button(mode, self.schema_manager_open, s))
                        .on_press(Message::OpenSchemaManager),
                    "Manage persistent user schemas for automatic detection",
                    tooltip::Position::Top,
                ),
                button(text("Reload").size(11))
                    .padding([2, 6])
                    .style(move |_, s| theme::pill_button(mode, false, s))
                    .on_press(Message::ReloadSchemas),
            ]
            .spacing(4)
            .align_y(Alignment::Center),
            pick_list(
                parser_choices,
                Some(self.selected_parser_choice()),
                Message::SelectParser,
            )
            .width(Length::Fill)
            .padding([3, 7])
            .text_size(12)
            .on_open(Message::CloseMenu)
            .style(move |_, s| theme::pick_list_style(mode, s))
            .menu_style(move |_| theme::pick_list_menu_style(mode)),
        ]
        .spacing(4);
        if !self.parsed.roots.is_empty() || self.explicit_schema.is_some() {
            let export_row = row![
                text("Export:")
                    .size(11)
                    .color(theme::muted_text_color(mode)),
                with_tooltip(
                    mode,
                    button(text("Copy C").size(10))
                        .padding([2, 6])
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::CopyLayoutExport(LayoutExportFormat::CStruct)),
                    "Copy parsed layout / active schema as C struct (.h)",
                    tooltip::Position::Top,
                ),
                with_tooltip(
                    mode,
                    button(text("Copy Rust").size(10))
                        .padding([2, 6])
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::CopyLayoutExport(LayoutExportFormat::RustStruct)),
                    "Copy parsed layout / active schema as Rust #[repr(C)] struct",
                    tooltip::Position::Top,
                ),
                with_tooltip(
                    mode,
                    button(text("Copy CSV").size(10))
                        .padding([2, 6])
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::CopyLayoutExport(LayoutExportFormat::Csv)),
                    "Copy parsed structure tree / schema table as CSV",
                    tooltip::Position::Top,
                ),
            ]
            .spacing(4)
            .align_y(Alignment::Center);
            tree_header = tree_header.push(export_row);
        }

        let mut tree_items: Vec<Element<'_, Message>> = Vec::new();
        if self.parsed.roots.is_empty() {
            tree_items.push(text("No recognized container headers").size(12).into());
        } else {
            self.push_tree_nodes(
                &self.parsed.roots,
                active_node_id,
                &active_chain,
                &mut tree_items,
            );
        }
        let tree_col = column(tree_items).spacing(2);

        sidebar_col
            .push(Space::new().height(4))
            .push(tree_header)
            .push(
                scrollable(container(tree_col).padding(4).width(Length::Fill)).height(Length::Fill),
            )
            .into()
    }

    fn push_tree_nodes<'a>(
        &'a self,
        nodes: &'a [StructureNode],
        active_id: Option<u64>,
        active_chain: &HashSet<u64>,
        out: &mut Vec<Element<'a, Message>>,
    ) {
        let mode = self.theme_mode;
        for node in nodes {
            let is_expanded = self.expanded_nodes.contains(&node.id);
            let is_active = active_id == Some(node.id);
            let is_ancestor = !is_active && active_chain.contains(&node.id);
            let indent = (node.depth * 12) as f32;

            let glyph = if node.has_children {
                if is_expanded { "v" } else { ">" }
            } else {
                "-"
            };

            let mut row_items = row![Space::new().width(Length::Fixed(indent))].spacing(4);
            if node.has_children {
                row_items = row_items.push(
                    button(text(glyph).size(11))
                        .padding([1, 5])
                        .style(move |_, s| theme::pill_button(mode, is_expanded, s))
                        .on_press(Message::TreeToggleExpand(node.id)),
                );
            } else {
                row_items = row_items.push(container(text(glyph).size(11)).padding([1, 5]));
            }

            let prefix = if is_active {
                "* "
            } else if is_ancestor {
                "+ "
            } else {
                ""
            };
            let is_editing_node = self
                .node_edit
                .as_ref()
                .is_some_and(|e| e.node_id == node.id);
            let label = format!("{prefix}{} ({})", node.name, node.summary);
            row_items = row_items.push(
                button(text(label).size(12))
                    .padding([2, 4])
                    .width(Length::Fill)
                    .style(move |_, s| theme::subtle_button(mode, is_active || is_ancestor, s))
                    .on_press(Message::TreeSelectNode {
                        offset: node.offset,
                        length: node.length,
                    }),
            );
            if !is_editing_node && (node.length >= 4 || (node.has_children && node.length > 0)) {
                row_items = row_items.push(with_tooltip(
                    mode,
                    button(text("Tab").size(10))
                        .padding([1, 5])
                        .style(move |_, s| theme::subtle_button(mode, false, s))
                        .on_press(Message::OpenSliceInTab {
                            offset: node.offset,
                            length: node.length,
                            label: Some(node.name.clone()),
                        }),
                    "Open this region as a new virtual tab",
                    tooltip::Position::Left,
                ));
            }
            if !self.doc.read_only()
                && !is_editing_node
                && let Some(hint) = &node.edit_hint
            {
                row_items = row_items.push(
                    button(text("Edit").size(10))
                        .padding([1, 5])
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::BeginNodeEdit {
                            node_id: node.id,
                            offset: node.offset,
                            len: node.length,
                            hint: hint.clone(),
                        }),
                );
            }
            if !self.doc.read_only()
                && let Some(repair) = &node.repair_bytes
            {
                row_items = row_items.push(
                    button(text("Fix").size(10))
                        .padding([1, 5])
                        .style(move |_, s| theme::accent_button(mode, s))
                        .on_press(Message::ApplyNodeRepair {
                            offset: node.offset,
                            bytes: repair.clone(),
                            label: node.name.clone(),
                        }),
                );
            }

            out.push(row_items.align_y(Alignment::Center).into());
            if let Some(edit) = &self.node_edit
                && edit.node_id == node.id
            {
                let edit_row = row![
                    Space::new().width(Length::Fixed(indent + 18.0)),
                    text_input("Value", &edit.input)
                        .id(Id::new(NODE_EDIT_INPUT_ID))
                        .on_input(Message::NodeEditInputChanged)
                        .on_submit(Message::CommitNodeEdit)
                        .width(Length::Fill)
                        .size(12),
                    button(text("Apply").size(11))
                        .padding([2, 6])
                        .style(move |_, s| theme::accent_button(mode, s))
                        .on_press(Message::CommitNodeEdit),
                    button(text("x").size(11))
                        .padding([2, 6])
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::CancelNodeEdit),
                ]
                .spacing(4)
                .align_y(Alignment::Center);
                out.push(edit_row.into());
            }
            if is_expanded && !node.children.is_empty() {
                self.push_tree_nodes(&node.children, active_id, active_chain, out);
            }
        }
    }

    fn view_status_bar(&self) -> Element<'_, Message> {
        let mode = self.theme_mode;
        let sel_info = match self.selection {
            Some((a, b)) => {
                let (s, e) = if a <= b { (a, b) } else { (b, a) };
                format!("Sel: {} B (0x{s:X}..=0x{e:X})", e - s + 1)
            }
            None => "Sel: 0 B".to_owned(),
        };
        let mode_label = if self.doc.read_only() {
            "READ-ONLY"
        } else {
            match self.edit_mode {
                EditMode::Overwrite => "OVERWRITE",
                EditMode::Insert => "INSERT",
            }
        };
        let field_note = if let Some(diff) = &self.diff {
            let l_byte = self
                .doc
                .read_vec(self.cursor, 1)
                .ok()
                .and_then(|v| v.first().copied())
                .map(|b| format!("{b:02X}"))
                .unwrap_or_else(|| "--".to_owned());
            let r_byte = diff
                .right_doc
                .read_vec(diff.right_cursor, 1)
                .ok()
                .and_then(|v| v.first().copied())
                .map(|b| format!("{b:02X}"))
                .unwrap_or_else(|| "--".to_owned());
            let hover_note = if let Some(h_off) = diff.right_hovered_offset {
                let hb = diff
                    .right_doc
                    .read_vec(h_off, 1)
                    .ok()
                    .and_then(|v| v.first().copied())
                    .map(|b| format!("{b:02X}"))
                    .unwrap_or_else(|| "--".to_owned());
                format!("  |  Hover R[0x{h_off:X}]={hb}")
            } else if let Some(h_off) = self.hovered_offset {
                let hb = self
                    .doc
                    .read_vec(h_off, 1)
                    .ok()
                    .and_then(|v| v.first().copied())
                    .map(|b| format!("{b:02X}"))
                    .unwrap_or_else(|| "--".to_owned());
                format!("  |  Hover L[0x{h_off:X}]={hb}")
            } else {
                String::new()
            };
            format!(
                "  |  L[0x{:X}]={l_byte} vs R[0x{:X}]={r_byte}{hover_note}",
                self.cursor, diff.right_cursor
            )
        } else if let Some(hover_off) = self.hovered_offset {
            match self.parsed.format_path_at(hover_off) {
                Some(path) => format!("  |  Hover 0x{hover_off:X}: {}", truncate_chars(&path, 96)),
                None => format!("  |  Hover: 0x{hover_off:X}"),
            }
        } else if let Some(split_hover) = self.split.as_ref().and_then(|s| s.hovered_offset) {
            match self.parsed.format_path_at(split_hover) {
                Some(path) => {
                    format!(
                        "  |  Split Hover 0x{split_hover:X}: {}",
                        truncate_chars(&path, 96)
                    )
                }
                None => format!("  |  Split Hover: 0x{split_hover:X}"),
            }
        } else {
            self.parsed
                .format_path_at(self.cursor)
                .map(|path| format!("  |  Path: {}", truncate_chars(&path, 96)))
                .unwrap_or_default()
        };

        let va_note = if self.base_address != 0 {
            format!(
                "  |  VA: 0x{:X}",
                self.base_address.wrapping_add(self.cursor)
            )
        } else {
            String::new()
        };
        let mut bar = row![
            text(format!(
                "Offset: 0x{:X} ({}){va_note}  |  Size: {} B  |  {}  |  {}{field_note}  |  {}",
                self.cursor,
                self.cursor,
                self.doc.len(),
                sel_info,
                mode_label,
                self.status_text()
            ))
            .size(12),
        ]
        .spacing(8)
        .align_y(Alignment::Center);

        if let Some(prog) = &self.active_progress {
            let pct = if prog.total > 0 {
                ((prog.current as f64 / prog.total as f64) * 100.0).min(100.0)
            } else {
                0.0
            };
            bar = bar
                .push(Space::new().width(Length::Fill))
                .push(
                    text(format!(
                        "{}: {:.0}% ({}/{})",
                        prog.label,
                        pct,
                        fmt_bytes_human(prog.current),
                        fmt_bytes_human(prog.total)
                    ))
                    .size(12),
                )
                .push(
                    button(text("Cancel").size(11))
                        .style(move |_, s| theme::pill_button(mode, false, s))
                        .on_press(Message::CancelActiveOp),
                );
        }

        container(bar)
            .padding([4, 8])
            .width(Length::Fill)
            .style(move |_| theme::toolbar_panel(mode))
            .into()
    }

    fn handle_key_event(&mut self, event: keyboard::Event) -> Task<Message> {
        match event {
            keyboard::Event::ModifiersChanged(mods) => {
                self.shift_held = mods.shift();
                return Task::none();
            }
            keyboard::Event::KeyPressed {
                key,
                modifiers,
                text: key_text,
                ..
            } => {
                self.shift_held = modifiers.shift();
                let any_modal_open = self.settings_open
                    || self.schema_manager_open
                    || self.integrity_checklist.is_some()
                    || self.command_palette_open;
                let cmd = modifiers.command() || modifiers.control();
                if cmd && let Key::Character(c) = &key {
                    let grid_focused = self.active_bar == ActiveBar::None
                        && self.pending_confirm.is_none()
                        && !any_modal_open
                        && self.inspector_edit.is_none()
                        && self.node_edit.is_none()
                        && !self.results_filter_focused;
                    if any_modal_open {
                        match c.as_str() {
                            "," => return self.update(Message::ToggleSettings),
                            "k" | "K" => return self.update(Message::ToggleCommandPalette),
                            "p" | "P" if modifiers.shift() => {
                                return self.update(Message::ToggleCommandPalette);
                            }
                            _ => return Task::none(),
                        }
                    }
                    match c.as_str() {
                        "," => return self.update(Message::ToggleSettings),
                        "k" | "K" => return self.update(Message::ToggleCommandPalette),
                        "p" | "P" if modifiers.shift() => {
                            return self.update(Message::ToggleCommandPalette);
                        }
                        "n" | "N" => return self.update(Message::NewFile),
                        "o" | "O" => return self.update(Message::RequestOpenDialog),
                        "t" | "T" => {
                            if modifiers.shift() {
                                if self.doc.read_only() {
                                    self.status_message =
                                        "Read-only mode: transform disabled".to_owned();
                                    return Task::none();
                                }
                                return self.open_bar(ActiveBar::Transform);
                            }
                            return self.update(Message::RequestNewTabDialog);
                        }
                        "w" | "W" if self.tab_count() > 1 => {
                            return self.update(Message::RequestCloseTab(self.active_tab_index()));
                        }
                        "g" | "G" if self.pending_confirm.is_none() => {
                            return self.open_bar(ActiveBar::GoTo);
                        }
                        "e" | "E" if self.pending_confirm.is_none() && !self.doc.is_empty() => {
                            return self.open_bar(ActiveBar::SelectRange);
                        }
                        "[" if self.pending_confirm.is_none() => {
                            return self.update(Message::NavigateBack);
                        }
                        "]" if self.pending_confirm.is_none() => {
                            return self.update(Message::NavigateForward);
                        }
                        "f" | "F" if self.pending_confirm.is_none() => {
                            return self.open_bar(ActiveBar::Search);
                        }
                        "b" | "B" => return self.open_bar(ActiveBar::Bookmarks),
                        "z" | "Z" if grid_focused => {
                            if modifiers.shift() {
                                return self.perform_redo();
                            }
                            return self.perform_undo();
                        }
                        "y" | "Y" if grid_focused => return self.perform_redo(),
                        "s" | "S" => {
                            if modifiers.shift() {
                                return pick_save_file_task();
                            }
                            return self.perform_save();
                        }
                        "c" | "C" if grid_focused => {
                            let fmt = match self.active_pane {
                                ActivePane::Ascii => CopyFormat::AsciiText,
                                ActivePane::Hex => CopyFormat::SpacedHex,
                            };
                            let bytes = self.selected_or_cursor_bytes(64 * 1024);
                            let txt = format_bytes(&bytes, fmt);
                            self.status_message =
                                format!("Copied {} byte(s) as {:?}", bytes.len(), fmt);
                            return clipboard::write(txt);
                        }
                        "v" | "V" if grid_focused => {
                            return clipboard::read().map(Message::ClipboardPaste);
                        }
                        "i" | "I" if grid_focused => return self.update(Message::ToggleEditMode),
                        "=" | "+" => return self.update(Message::ZoomIn),
                        "-" => return self.update(Message::ZoomOut),
                        "0" => return self.update(Message::ZoomReset),
                        _ => {}
                    }
                }

                if self.integrity_checklist.is_some() {
                    match key {
                        Key::Named(Named::Escape) => {
                            return self.update(Message::IntegrityDismiss);
                        }
                        Key::Named(Named::Enter) => {
                            let can_repair = self.integrity_checklist.as_ref().is_some_and(|st| {
                                !self.doc.read_only() && st.selected.iter().any(|&v| v)
                            });
                            if can_repair {
                                return self.update(Message::IntegrityRepairAndContinue);
                            }
                            return Task::none();
                        }
                        _ => return Task::none(),
                    }
                }

                if self.schema_manager_open {
                    if key == Key::Named(Named::Escape) {
                        return self.update(Message::CloseSchemaManager);
                    }
                    return Task::none();
                }

                if self.settings_open {
                    if key == Key::Named(Named::Escape) {
                        return self.update(Message::CloseSettings);
                    }
                    return Task::none();
                }

                if self.command_palette_open {
                    match key {
                        Key::Named(Named::Escape) => {
                            return self.update(Message::CloseCommandPalette);
                        }
                        Key::Named(Named::ArrowDown) => {
                            return self.update(Message::CommandPaletteMoveSelection(1));
                        }
                        Key::Named(Named::ArrowUp) => {
                            return self.update(Message::CommandPaletteMoveSelection(-1));
                        }
                        Key::Named(Named::Enter) => {
                            return self.update(Message::CommandPaletteExecuteSelected);
                        }
                        _ => return Task::none(),
                    }
                }

                if key == Key::Named(Named::Escape) {
                    if self.open_menu.take().is_some() {
                        self.context_menu = None;
                        return Task::none();
                    }
                    if self.context_menu.take().is_some() {
                        return Task::none();
                    }
                    if self.pending_confirm.is_some() {
                        return self.update(Message::ConfirmCancel);
                    }
                    if self.inspector_edit.take().is_some() {
                        return Task::none();
                    }
                    if self.node_edit.take().is_some() {
                        return Task::none();
                    }
                    if self.results_filter_focused {
                        self.results_filter_focused = false;
                        return Task::none();
                    }
                    if self.active_bar != ActiveBar::None {
                        self.active_bar = ActiveBar::None;
                        self.recompute_grid_layout();
                        return Task::none();
                    }
                    if self.results_open {
                        self.results_open = false;
                        self.results_filter_focused = false;
                        self.recompute_grid_layout();
                        return Task::none();
                    }
                    self.selection = None;
                    self.selection_anchor = None;
                    self.nibble_low = false;
                    self.refresh_grid();
                    return self.refresh_selection_stats();
                }

                if self.active_bar != ActiveBar::None
                    || self.pending_confirm.is_some()
                    || self.integrity_checklist.is_some()
                    || self.schema_manager_open
                    || self.inspector_edit.is_some()
                    || self.node_edit.is_some()
                    || self.results_filter_focused
                    || self.command_palette_open
                {
                    return Task::none();
                }

                let bpr = self.grid_config.bytes_per_row as u64;
                let vis = self.grid_config.visible_rows as u64;
                let doc_len = self.doc.len();
                let extend = modifiers.shift();

                match key {
                    Key::Named(Named::ArrowLeft) if modifiers.alt() => {
                        return self.update(Message::NavigateBack);
                    }
                    Key::Named(Named::ArrowRight) if modifiers.alt() => {
                        return self.update(Message::NavigateForward);
                    }
                    Key::Named(Named::ArrowLeft) => {
                        return self.move_cursor(self.cursor.saturating_sub(1), extend);
                    }
                    Key::Named(Named::ArrowRight) => {
                        return self.move_cursor(self.cursor.saturating_add(1), extend);
                    }
                    Key::Named(Named::ArrowUp) => {
                        return self.move_cursor(self.cursor.saturating_sub(bpr), extend);
                    }
                    Key::Named(Named::ArrowDown) => {
                        return self.move_cursor(self.cursor.saturating_add(bpr), extend);
                    }
                    Key::Named(Named::PageUp) => {
                        return self.move_cursor(self.cursor.saturating_sub(bpr * vis), extend);
                    }
                    Key::Named(Named::PageDown) => {
                        return self.move_cursor(self.cursor.saturating_add(bpr * vis), extend);
                    }
                    Key::Named(Named::Home) => return self.move_cursor(0, extend),
                    Key::Named(Named::End) => {
                        return self.move_cursor(doc_len.saturating_sub(1), extend);
                    }
                    Key::Named(Named::Tab) if modifiers.control() && self.tab_count() > 1 => {
                        if modifiers.shift() {
                            return self.update(Message::PrevTab);
                        }
                        return self.update(Message::NextTab);
                    }
                    Key::Named(Named::Tab) => {
                        if self.grid_config.show_text_column {
                            self.active_pane = match self.active_pane {
                                ActivePane::Hex => ActivePane::Ascii,
                                ActivePane::Ascii => ActivePane::Hex,
                            };
                            self.nibble_low = false;
                            self.refresh_grid();
                        }
                    }
                    Key::Named(Named::Insert) => {
                        self.edit_mode = match self.edit_mode {
                            EditMode::Overwrite => EditMode::Insert,
                            EditMode::Insert => EditMode::Overwrite,
                        };
                        self.nibble_low = false;
                        self.refresh_grid();
                    }
                    Key::Named(Named::F8) if self.diff.is_some() => {
                        return self.jump_diff_hunk(!modifiers.shift());
                    }
                    Key::Named(Named::Backspace) => {
                        if !self.doc.read_only() && self.edit_mode == EditMode::Insert {
                            if self.selection.is_some() {
                                return self.delete_active_selection();
                            } else if self.cursor > 0 {
                                let del_off = self.cursor - 1;
                                if self.doc.delete(del_off, 1).is_ok() {
                                    self.cursor = del_off;
                                    self.selection = None;
                                    self.selection_anchor = None;
                                    self.nibble_low = false;
                                    self.ensure_cursor_visible();
                                    self.refresh_grid();
                                    return self.after_doc_edit_tasks();
                                }
                            }
                        }
                    }
                    Key::Named(Named::Delete) => {
                        if !self.doc.read_only() && self.edit_mode == EditMode::Insert {
                            if self.selection.is_some() {
                                return self.delete_active_selection();
                            } else if self.cursor < self.doc.len()
                                && self.doc.delete(self.cursor, 1).is_ok()
                            {
                                self.selection = None;
                                self.selection_anchor = None;
                                self.nibble_low = false;
                                self.refresh_grid();
                                return self.after_doc_edit_tasks();
                            }
                        }
                    }
                    _ => {
                        if !cmd
                            && let Some(txt) = key_text
                            && let Some(ch) = txt.chars().next()
                        {
                            return self.handle_byte_typing(ch);
                        }
                    }
                }
            }
            _ => {}
        }
        Task::none()
    }

    fn delete_active_selection(&mut self) -> Task<Message> {
        let Some((a, b)) = self.selection else {
            return Task::none();
        };
        let (s, e) = if a <= b { (a, b) } else { (b, a) };
        if self.doc.replace_range(s, e, &[]).is_ok() {
            self.cursor = s.min(self.doc.len());
            self.selection = None;
            self.selection_anchor = None;
            self.nibble_low = false;
            self.top_row = self.top_row.min(self.max_top_row());
            self.ensure_cursor_visible();
            self.refresh_grid();
            return self.after_doc_edit_tasks();
        }
        Task::none()
    }

    fn handle_byte_typing(&mut self, ch: char) -> Task<Message> {
        if self.doc.read_only() {
            self.status_message = "Read-only mode: editing disabled".to_owned();
            return Task::none();
        }

        match self.active_pane {
            ActivePane::Hex => {
                let Some(nib) = ch.to_digit(16).map(|d| d as u8) else {
                    return Task::none();
                };
                if self.edit_mode == EditMode::Insert && !self.nibble_low {
                    let byte = nib << 4;
                    if let Err(e) = self.doc.insert(self.cursor, &[byte]) {
                        self.status_message = format!("Edit error: {e}");
                        return Task::none();
                    }
                    self.nibble_low = true;
                } else {
                    let existing = self
                        .doc
                        .read_vec(self.cursor, 1)
                        .ok()
                        .and_then(|v| v.first().copied())
                        .unwrap_or(0);
                    let updated = if self.nibble_low {
                        (existing & 0xF0) | nib
                    } else {
                        (nib << 4) | (existing & 0x0F)
                    };
                    if let Err(e) = self.doc.overwrite(self.cursor, &[updated]) {
                        self.status_message = format!("Edit error: {e}");
                        return Task::none();
                    }
                    if self.nibble_low {
                        self.nibble_low = false;
                        self.cursor = self.cursor.saturating_add(1).min(self.doc.len());
                    } else {
                        self.nibble_low = true;
                    }
                }
                self.selection = None;
                self.selection_anchor = None;
                self.ensure_cursor_visible();
                self.refresh_grid();
                self.after_doc_edit_tasks()
            }
            ActivePane::Ascii => {
                if !ch.is_ascii() || ch.is_ascii_control() {
                    return Task::none();
                }
                if let Err(e) = self.doc.write_byte(self.cursor, ch as u8, self.edit_mode) {
                    self.status_message = format!("Edit error: {e}");
                    return Task::none();
                }
                self.cursor = self.cursor.saturating_add(1).min(self.doc.len());
                self.selection = None;
                self.selection_anchor = None;
                self.ensure_cursor_visible();
                self.refresh_grid();
                self.after_doc_edit_tasks()
            }
        }
    }

    fn handle_clipboard_paste(&mut self, maybe_text: Option<String>) -> Task<Message> {
        if self.doc.read_only() {
            self.status_message = "Read-only mode: paste disabled".to_owned();
            return Task::none();
        }
        let Some(raw_text) = maybe_text else {
            return Task::none();
        };
        if raw_text.is_empty() {
            return Task::none();
        }

        let bytes = match self.active_pane {
            ActivePane::Hex => match parse_smart_paste(&raw_text) {
                Ok((b, _kind)) => b,
                Err(err) => {
                    // The error can quote a whole line of the pasted text.
                    self.status_message = format!("Paste error: {}", status_error_text(&err));
                    return Task::none();
                }
            },
            ActivePane::Ascii => raw_text.into_bytes(),
        };
        if bytes.is_empty() {
            return Task::none();
        }

        let paste_count = bytes.len() as u64;
        let res = match (self.edit_mode, self.selection) {
            (EditMode::Insert, Some((a, b))) => {
                let (s, e) = if a <= b { (a, b) } else { (b, a) };
                self.cursor = s;
                self.doc.replace_range(s, e, &bytes)
            }
            (EditMode::Insert, None) => self.doc.insert(self.cursor, &bytes),
            (EditMode::Overwrite, _) => self.doc.overwrite(self.cursor, &bytes),
        };

        if let Err(err) = res {
            self.status_message = format!("Paste error: {err}");
            return Task::none();
        }

        self.cursor = self.cursor.saturating_add(paste_count).min(self.doc.len());
        self.selection = None;
        self.selection_anchor = None;
        self.nibble_low = false;
        self.ensure_cursor_visible();
        self.refresh_grid();
        self.status_message = format!("Pasted {paste_count} byte(s)");
        self.after_doc_edit_tasks()
    }

    fn open_bar(&mut self, bar: ActiveBar) -> Task<Message> {
        self.active_bar = bar;
        self.results_filter_focused = false;
        self.recompute_grid_layout();
        match self.active_bar {
            ActiveBar::GoTo => focus(Id::new(GOTO_INPUT_ID)),
            ActiveBar::SelectRange => {
                let (start, len_val) = if let Some((a, b)) = self.selection {
                    let s = a.min(b);
                    let e = a.max(b);
                    let second = if self.select_by_end {
                        format!("0x{e:X}")
                    } else {
                        format!("{}", e.saturating_sub(s).saturating_add(1))
                    };
                    (s, Some(second))
                } else if self.select_by_end {
                    (self.cursor, Some(format!("0x{:X}", self.cursor)))
                } else {
                    (self.cursor, None)
                };
                self.select_start_input = format!("0x{start:X}");
                if let Some(second) = len_val {
                    self.select_len_input = second;
                }
                focus(Id::new(SELECT_LEN_INPUT_ID))
            }
            ActiveBar::Search => focus(Id::new(SEARCH_INPUT_ID)),
            ActiveBar::Bookmarks => {
                self.bookmark_input = self
                    .parsed
                    .node_path_at(self.cursor)
                    .last()
                    .map(|n| n.name.clone())
                    .unwrap_or_else(|| format!("0x{:X}", self.cursor));
                focus(Id::new(BOOKMARK_INPUT_ID))
            }
            ActiveBar::Transform => focus(Id::new(TRANSFORM_INPUT_ID)),
            ActiveBar::BaseAddress => {
                self.base_address_input = if self.base_address != 0 {
                    format!("0x{:X}", self.base_address)
                } else {
                    "0x0".to_owned()
                };
                focus(Id::new(BASE_ADDR_INPUT_ID))
            }
            ActiveBar::Strings
            | ActiveBar::CustomCrc
            | ActiveBar::Patch
            | ActiveBar::FileTools
            | ActiveBar::None => Task::none(),
        }
    }

    fn toggle_bar(&mut self, bar: ActiveBar) -> Task<Message> {
        if self.active_bar == bar {
            self.active_bar = ActiveBar::None;
            self.recompute_grid_layout();
            Task::none()
        } else {
            self.open_bar(bar)
        }
    }

    fn build_search_query(&self) -> Result<SearchQuery, String> {
        match self.search_mode {
            SearchMode::Hex => {
                let masked = parse_hex_wildcard_pattern(&self.search_input)
                    .map_err(|e| format!("Search pattern error: {e}"))?;
                if masked.iter().all(|m: &MaskedByte| m.mask == 0xFF) {
                    Ok(SearchQuery::Bytes(
                        masked.into_iter().map(|m| m.value).collect(),
                    ))
                } else {
                    Ok(SearchQuery::MaskedBytes(masked))
                }
            }
            SearchMode::Utf8 => {
                if self.search_input.is_empty() {
                    return Err("Enter a search string".to_owned());
                }
                Ok(SearchQuery::Utf8 {
                    text: self.search_input.clone(),
                    case_sensitive: self.search_case_sensitive,
                })
            }
            SearchMode::Utf16 => {
                if self.search_input.is_empty() {
                    return Err("Enter a UTF-16 search string".to_owned());
                }
                Ok(SearchQuery::Utf16 {
                    text: self.search_input.clone(),
                    endian: self.endianness,
                    case_sensitive: self.search_case_sensitive,
                })
            }
            SearchMode::Number(kind) => {
                let bytes = parse_typed_search_bytes(kind, &self.search_input, self.endianness)
                    .map_err(|e| format!("Typed search error: {e}"))?;
                Ok(SearchQuery::Bytes(bytes))
            }
            SearchMode::Regex => {
                let _ = CompiledRegex::compile(&self.search_input, self.search_case_sensitive)
                    .map_err(|e| format!("Regex error: {e}"))?;
                Ok(SearchQuery::Regex {
                    pattern: self.search_input.clone(),
                    case_sensitive: self.search_case_sensitive,
                })
            }
        }
    }

    fn parse_replace_bytes(&self) -> Result<Vec<u8>, String> {
        match self.search_mode {
            SearchMode::Hex => parse_hex_pattern(&self.replace_input)
                .map_err(|e| format!("Replace hex error: {e}")),
            SearchMode::Utf8 | SearchMode::Regex => Ok(self.replace_input.as_bytes().to_vec()),
            SearchMode::Utf16 => {
                if self.replace_input.is_empty() {
                    Ok(Vec::new())
                } else {
                    DataInspector::encode(
                        InspectorField::Utf16,
                        &self.replace_input,
                        self.endianness,
                    )
                    .map_err(|e| format!("Replace UTF-16 error: {e}"))
                }
            }
            SearchMode::Number(kind) => {
                parse_typed_search_bytes(kind, &self.replace_input, self.endianness)
                    .map_err(|e| format!("Replace number error: {e}"))
            }
        }
    }

    fn start_search(&mut self, dir: SearchDirection) -> Task<Message> {
        let start = match dir {
            SearchDirection::Forward => {
                if self.search_mode == SearchMode::Regex
                    && let Some((a, b)) = self.selection
                    && a.min(b) == self.cursor
                {
                    a.max(b).saturating_add(1).min(self.doc.len())
                } else {
                    self.cursor.saturating_add(1).min(self.doc.len())
                }
            }
            SearchDirection::Backward => self.cursor,
        };
        self.start_search_from(dir, start)
    }

    fn start_search_from(&mut self, dir: SearchDirection, start_offset: u64) -> Task<Message> {
        let query = match self.build_search_query() {
            Ok(q) => q,
            Err(e) => {
                self.status_message = e;
                return Task::none();
            }
        };

        if self.refuse_while_saving_or_replacing("searching") {
            return Task::none();
        }
        if let Some(prev) = self.active_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        self.op_gen = self.op_gen.saturating_add(1);
        let generation = self.op_gen;
        let cancel = Arc::new(AtomicBool::new(false));
        self.active_cancel = Some(Arc::clone(&cancel));
        let snap = self.doc.snapshot();
        let doc_len = snap.len();
        let match_len = query.match_byte_len();
        let start = start_offset.min(doc_len);
        #[cfg(test)]
        tests::SEARCH_START.set(Some((dir, start)));
        self.active_progress = Some(OpProgress {
            label: "Searching".to_owned(),
            current: 0,
            total: doc_len,
        });
        self.status_message = "Searching...".to_owned();

        Task::stream(stream::channel(32, async move |mut sender| {
            let (done_tx, done_rx) = oneshot::channel();
            let mut progress_tx = sender.clone();

            std::thread::spawn(move || {
                let mut last_sent = Instant::now() - Duration::from_secs(1);
                let mut emit = |scanned: u64, total: u64| {
                    if last_sent.elapsed() >= Duration::from_millis(40) {
                        last_sent = Instant::now();
                        let _ = progress_tx
                            .try_send(Message::SearchProgress(generation, scanned, total));
                    }
                };

                let mut wrapped = false;
                let mut found_len = match_len;
                let result = match dir {
                    SearchDirection::Forward => {
                        match search_next_match(&snap, &query, start, &cancel, |p| {
                            emit(p.scanned_bytes, doc_len);
                        }) {
                            Ok(Some(hit)) => {
                                found_len = hit.len;
                                Ok(Some(hit.offset))
                            }
                            Ok(None) if start > 0 => {
                                wrapped = true;
                                match search_next_match(&snap, &query, 0, &cancel, |p| {
                                    emit(doc_len.saturating_sub(start) + p.scanned_bytes, doc_len);
                                }) {
                                    Ok(Some(hit)) if hit.offset < start => {
                                        found_len = hit.len;
                                        Ok(Some(hit.offset))
                                    }
                                    Ok(_) => Ok(None),
                                    Err(e) => Err(format!("Search stopped: {e}")),
                                }
                            }
                            Ok(None) => Ok(None),
                            Err(e) => Err(format!("Search stopped: {e}")),
                        }
                    }
                    SearchDirection::Backward => {
                        match search_prev_match(&snap, &query, start, &cancel, |p| {
                            emit(p.scanned_bytes, doc_len);
                        }) {
                            Ok(Some(hit)) => {
                                found_len = hit.len;
                                Ok(Some(hit.offset))
                            }
                            Ok(None) if start < doc_len => {
                                wrapped = true;
                                match search_prev_match(&snap, &query, doc_len, &cancel, |p| {
                                    emit(start + p.scanned_bytes, doc_len);
                                }) {
                                    Ok(Some(hit)) if hit.offset >= start => {
                                        found_len = hit.len;
                                        Ok(Some(hit.offset))
                                    }
                                    Ok(_) => Ok(None),
                                    Err(e) => Err(format!("Search stopped: {e}")),
                                }
                            }
                            Ok(None) => Ok(None),
                            Err(e) => Err(format!("Search stopped: {e}")),
                        }
                    }
                };

                let _ = done_tx.send(Message::SearchCompleted {
                    generation,
                    match_len: found_len,
                    wrapped,
                    result,
                });
            });

            if let Ok(done_msg) = done_rx.await {
                let _ = sender.send(done_msg).await;
            }
        }))
    }

    fn spawn_minimap_task(&mut self) -> Task<Message> {
        if let Some(flag) = self.minimap_cancel.take() {
            flag.store(true, Ordering::Relaxed);
        }
        self.minimap_gen = self.minimap_gen.saturating_add(1);
        self.minimap_pending = true;
        let generation = self.minimap_gen;
        let revision = self.doc.edit_epoch();
        let snap = self.doc.snapshot();
        let cancel = Arc::new(AtomicBool::new(false));
        self.minimap_cancel = Some(cancel.clone());
        Task::perform(
            async move {
                let buckets =
                    compute_minimap_profile(&snap, 256, 256, &cancel).map_err(|e| e.to_string());
                (generation, revision, buckets)
            },
            |(generation, revision, buckets)| Message::MinimapComputed {
                generation,
                revision,
                buckets,
            },
        )
    }

    fn spawn_parse_task(&mut self) -> Task<Message> {
        self.parse_gen = self.parse_gen.saturating_add(1);
        self.parse_pending = true;
        let generation = self.parse_gen;
        let parse = self.structure_parse_job();
        Task::perform(
            async move { (generation, parse()) },
            |(generation, parsed)| Message::ParsedCompleted(generation, parsed),
        )
    }

    /// Captures what the Structure parse of the active document needs. `spawn_parse_task`
    /// runs the returned job in the background.
    fn structure_parse_job(&self) -> impl FnOnce() -> ParsedDocument + Send + 'static {
        let snap = self.doc.snapshot();
        let doc_path = self.doc.path().map(Path::to_path_buf);
        let explicit_fmt = self.explicit_format;
        let explicit = self.explicit_schema.clone();
        let registry = self.schema_registry.clone();
        let builtins = self.builtin_schemas.clone();
        move || {
            let mut parsed = parse_document_for_path(
                &snap,
                doc_path.as_deref(),
                explicit_fmt,
                explicit.as_deref(),
                &registry,
            );
            mark_builtin_schema_label(
                &mut parsed,
                &snap,
                doc_path.as_deref(),
                explicit.as_ref(),
                &registry,
                &builtins,
            );
            parsed
        }
    }

    /// The Structure panel's parser list entry for the active document.
    fn selected_parser_choice(&self) -> ParserChoice {
        if let Some(spec) = &self.explicit_schema {
            ParserChoice::Schema {
                id: spec.id.clone(),
                name: spec.name.clone(),
                builtin: is_builtin(&self.builtin_schemas, spec),
            }
        } else if let Some(fmt) = self.explicit_format {
            ParserChoice::Builtin(fmt)
        } else {
            ParserChoice::Auto
        }
    }

    fn clear_integrity_checklist(&mut self) {
        if let Some(st) = self.integrity_checklist.take()
            && !matches!(st.target, IntegrityChecklistTarget::ManualOnly)
        {
            self.after_save_action = None;
        }
    }

    fn close_all_modals(&mut self) {
        self.open_menu = None;
        self.context_menu = None;
        self.command_palette_open = false;
        self.schema_manager_open = false;
        self.settings_open = false;
        self.clear_integrity_checklist();
    }

    fn request_open_path(&mut self, path: PathBuf) -> Task<Message> {
        // Fail before asking to save changes for a path that cannot be opened anyway.
        if let Err(err) = ensure_regular_file(&path) {
            self.status_message = format!("Open failed: {}", nybble_core::CoreError::Io(err));
            return Task::none();
        }
        if self.doc.is_dirty() {
            self.close_all_modals();
            self.pending_confirm = Some(PendingAction::OpenPath(path));
            self.recompute_grid_layout();
            self.status_message = "Save changes before opening dropped file?".to_owned();
            Task::none()
        } else {
            let ro = self.config.default_read_only;
            self.load_file_now(path, ro)
        }
    }

    fn open_doc_with_budget(
        &self,
        path: &Path,
        read_only: bool,
    ) -> Result<Document, nybble_core::CoreError> {
        open_regular_file(
            path,
            read_only,
            self.config.memory_profile.page_cache_bytes(),
            self.config.memory_profile.max_undo_steps(),
        )
    }

    fn sync_grid_prefs_from_config(&mut self) {
        let bpr = match self.config.bytes_per_row {
            8 | 16 | 32 => self.config.bytes_per_row,
            _ => 16,
        };
        if self.grid_config.font_size != self.config.font_size {
            let preserved = self.grid_config;
            self.grid_config = HexGridConfig::with_scale_and_font(
                bpr,
                preserved.visible_rows,
                preserved.render_scale,
                self.config.font_size,
            );
            self.grid_config.base_address = preserved.base_address;
        } else {
            self.grid_config.bytes_per_row = bpr;
        }
        self.grid_config.byte_group = match self.config.byte_group {
            1 | 2 | 4 | 8 => self.config.byte_group,
            _ => 1,
        };
        self.grid_config.decimal_offsets = self.config.decimal_offsets;
        self.grid_config.text_encoding = self.config.text_encoding;
        self.grid_config.lowercase_hex = self.config.lowercase_hex;
        self.grid_config.dim_null_bytes = self.config.dim_null_bytes;
        self.grid_config.show_structure_tints = self.config.show_structure_tints;
        self.grid_config.show_text_column = self.config.show_text_column;
        if !self.config.show_text_column {
            if self.active_pane == ActivePane::Ascii {
                self.active_pane = ActivePane::Hex;
            }
            for tab in self
                .tabs_before
                .iter_mut()
                .chain(self.tabs_after.iter_mut())
            {
                if tab.active_pane == ActivePane::Ascii {
                    tab.active_pane = ActivePane::Hex;
                }
            }
        }
        self.recompute_grid_layout();
    }

    fn apply_font_size(&mut self, size: HexFontSize) {
        self.config.font_size = size;
        let vis_rows = visible_rows_for_window(
            self.window_size.height,
            self.active_bar,
            size,
            WindowLayoutFlags {
                has_confirm: self.pending_confirm.is_some(),
                has_external_banner: self.external_change_detected,
                has_watch_banner: self.watch_delta.is_some(),
                has_diff: self.diff.is_some(),
                has_tab_bar: self.tab_count() > 1,
                results_open: self.results_open,
                diff_hunks_open: self.diff.as_ref().is_some_and(|d| d.hunks_drawer_open),
            },
        );
        let prev = self.grid_config;
        let mut next = HexGridConfig::with_scale_and_font(
            prev.bytes_per_row,
            vis_rows,
            prev.render_scale,
            size,
        );
        next.byte_group = prev.effective_byte_group();
        next.decimal_offsets = prev.decimal_offsets;
        next.base_address = prev.base_address;
        next.text_encoding = prev.text_encoding;
        next.lowercase_hex = prev.lowercase_hex;
        next.dim_null_bytes = prev.dim_null_bytes;
        next.show_structure_tints = prev.show_structure_tints;
        next.show_text_column = prev.show_text_column;
        self.grid_config = next;

        let max_top = self.max_top_row();
        self.top_row = self.top_row.min(max_top);
        self.ensure_cursor_visible();
        if let Some(split) = &mut self.split {
            let split_max = total_rows_for(self.doc.len(), self.grid_config.bytes_per_row)
                .saturating_sub(vis_rows as u64);
            split.top_row = split.top_row.min(split_max);
        }
        if let Some(diff) = &mut self.diff {
            let right_max = total_rows_for(diff.right_doc.len(), self.grid_config.bytes_per_row)
                .saturating_sub(vis_rows as u64);
            diff.right_top_row = diff.right_top_row.min(right_max);
        }
        self.save_config();
        self.refresh_hover();
        self.refresh_grid();
        self.refresh_right_grid();
        self.status_message = format!("Grid font size: {}", size.label());
    }

    /// Writes the open tabs to the last-session file when session restore is on (removes it when
    /// no tab has a file). A session too large to be read back is not written: the previous file
    /// is left as it was, and the status bar says so (see [`Self::last_session_note`]) until a
    /// later call writes it.
    fn persist_last_session(&mut self) {
        self.last_session_note = None;
        if !self.config.restore_last_session {
            return;
        }
        let Some(dir) = &self.config_dir else {
            return;
        };
        let sess_path = last_session_path(dir);
        let ws = self.build_workspace_file();
        if ws.tabs.is_empty() {
            let _ = std::fs::remove_file(sess_path);
        } else if let Err(err @ WorkspaceSaveError::TooLarge { .. }) =
            ws.save_private_to_path(&sess_path)
        {
            self.last_session_note = Some(format!("Last session not saved: {err}"));
        }
    }

    /// The status message as the status bar shows it: followed by [`Self::last_session_note`]
    /// while there is one.
    fn status_text(&self) -> String {
        let mut text = self.status_message.clone();
        append_status_note(&mut text, self.last_session_note.as_deref());
        text
    }

    fn perform_revert_to_saved(&mut self) -> Task<Message> {
        if self.refuse_while_saving_or_replacing("reverting") {
            return Task::none();
        }
        self.pending_confirm = None;
        self.after_save_action = None;
        if let Some(path) = self.doc.path().map(Path::to_path_buf) {
            let ro = self.doc.read_only();
            let saved_cursor = self.cursor;
            return match self.open_doc_with_budget(&path, ro) {
                Ok(doc) => {
                    self.cancel_non_save_ops();
                    if self.diff.as_ref().is_some_and(|d| d.is_unsaved_diff) {
                        self.close_diff_session();
                    }
                    self.doc = doc;
                    self.cursor = saved_cursor.min(self.doc.len().saturating_sub(1));
                    self.selection = None;
                    self.selection_anchor = None;
                    self.nibble_low = false;
                    self.top_row = self.top_row.min(self.max_top_row());
                    self.external_change_detected = false;
                    self.watch_delta = None;
                    self.watch_prev_doc = None;
                    self.inspector_edit = None;
                    self.node_edit = None;
                    self.crc_result = None;
                    self.find_results = None;
                    self.extracted_strings = None;
                    self.results_filter.clear();
                    self.results_open = false;
                    self.results_filter_focused = false;
                    self.recompute_grid_layout();
                    self.ensure_cursor_visible();
                    self.refresh_hover();
                    self.refresh_grid();
                    self.watch_reload_count = 0;
                    self.status_message = format!(
                        "Reverted {} to saved file ({} B)",
                        path.display(),
                        self.doc.len()
                    );
                    self.after_doc_edit_tasks()
                }
                Err(err) => {
                    self.status_message = format!("Revert failed: {err}");
                    Task::none()
                }
            };
        }

        if !self.doc.is_dirty() {
            self.recompute_grid_layout();
            self.status_message = "No unsaved changes to revert".to_owned();
            return Task::none();
        }

        self.doc.revert_in_memory();
        self.cancel_non_save_ops();
        if self.diff.as_ref().is_some_and(|d| d.is_unsaved_diff) {
            self.close_diff_session();
        }
        self.cursor = self.cursor.min(self.doc.len().saturating_sub(1));
        self.selection = None;
        self.selection_anchor = None;
        self.nibble_low = false;
        self.top_row = self.top_row.min(self.max_top_row());
        self.inspector_edit = None;
        self.node_edit = None;
        self.crc_result = None;
        self.find_results = None;
        self.extracted_strings = None;
        self.results_filter.clear();
        self.results_open = false;
        self.results_filter_focused = false;
        self.recompute_grid_layout();
        self.ensure_cursor_visible();
        self.refresh_hover();
        self.refresh_grid();
        self.watch_reload_count = 0;
        self.status_message = "Reverted in-memory edits".to_owned();
        self.after_doc_edit_tasks()
    }

    fn apply_memory_profile_to_all_tabs(&mut self) {
        let page_cache_bytes = self.config.memory_profile.page_cache_bytes();
        let max_undo = self.config.memory_profile.max_undo_steps();
        self.doc.set_page_cache_bytes(page_cache_bytes);
        self.doc.set_max_undo_steps(max_undo);
        if let Some(d) = &mut self.diff {
            d.right_doc.set_page_cache_bytes(page_cache_bytes);
        }
        if let Some(prev) = &mut self.watch_prev_doc {
            prev.set_page_cache_bytes(page_cache_bytes);
        }
        for tab in self
            .tabs_before
            .iter_mut()
            .chain(self.tabs_after.iter_mut())
        {
            tab.doc.set_page_cache_bytes(page_cache_bytes);
            tab.doc.set_max_undo_steps(max_undo);
            if let Some(d) = &mut tab.diff {
                d.right_doc.set_page_cache_bytes(page_cache_bytes);
            }
            if let Some(prev) = &mut tab.watch_prev_doc {
                prev.set_page_cache_bytes(page_cache_bytes);
            }
        }
    }

    fn total_cached_page_bytes(&self) -> usize {
        let mut seen = HashSet::new();
        let mut total = 0usize;
        let mut add_doc = |doc: &Document| {
            if let Some(id) = doc.page_cache_id() {
                if seen.insert(id) {
                    total = total.saturating_add(doc.cached_page_bytes());
                }
            } else {
                total = total.saturating_add(doc.cached_page_bytes());
            }
        };
        add_doc(&self.doc);
        if let Some(d) = &self.diff {
            add_doc(&d.right_doc);
        }
        if let Some(prev) = &self.watch_prev_doc {
            add_doc(prev);
        }
        for tab in self.tabs_before.iter().chain(self.tabs_after.iter()) {
            add_doc(&tab.doc);
            if let Some(d) = &tab.diff {
                add_doc(&d.right_doc);
            }
            if let Some(prev) = &tab.watch_prev_doc {
                add_doc(prev);
            }
        }
        total
    }

    fn clear_all_page_caches(&self) {
        self.doc.clear_page_cache();
        if let Some(d) = &self.diff {
            d.right_doc.clear_page_cache();
        }
        if let Some(prev) = &self.watch_prev_doc {
            prev.clear_page_cache();
        }
        for tab in self.tabs_before.iter().chain(self.tabs_after.iter()) {
            tab.doc.clear_page_cache();
            if let Some(d) = &tab.diff {
                d.right_doc.clear_page_cache();
            }
            if let Some(prev) = &tab.watch_prev_doc {
                prev.clear_page_cache();
            }
        }
    }

    fn load_file_now(&mut self, path: PathBuf, read_only: bool) -> Task<Message> {
        if self.refuse_while_saving_or_replacing("opening a file") {
            return Task::none();
        }
        let doc = match self.open_doc_with_budget(&path, read_only) {
            Ok(doc) => doc,
            Err(err) => {
                self.status_message = format!("Open failed: {err}");
                return Task::none();
            }
        };

        self.close_all_modals();
        self.cancel_non_save_ops();
        self.pending_confirm = None;
        self.edit_mode = self.config.default_edit_mode.into();
        self.after_save_action = None;
        self.explicit_schema = None;
        self.explicit_schema_path = None;
        self.explicit_format = None;
        self.inspector_edit = None;
        self.node_edit = None;
        self.crc_result = None;
        self.base_address = 0;
        self.base_address_input = "0x0".to_owned();
        self.grid_config.base_address = 0;
        self.minimap_buckets.clear();
        self.minimap_pending = false;
        self.external_change_detected = false;
        self.watch_mode = false;
        self.watch_reload_count = 0;
        self.watch_delta = None;
        self.watch_prev_doc = None;
        self.nav_back.clear();
        self.nav_forward.clear();
        let (bookmarks, bookmark_warning) = match self.config_dir.as_deref() {
            Some(dir) => {
                let loaded = load_file_bookmarks(dir, &path);
                (loaded.value, loaded.warning)
            }
            None => (Vec::new(), None),
        };
        self.bookmarks = bookmarks;
        self.bookmark_input.clear();
        self.split = None;
        self.find_results = None;
        self.extracted_strings = None;
        self.results_filter.clear();
        self.results_open = false;
        self.results_filter_focused = false;
        self.hovered_point = None;
        self.hovered_offset = None;
        if let Some(mut diff) = self.diff.take()
            && let Some(flag) = diff.diff_cancel.take()
        {
            flag.store(true, Ordering::Relaxed);
        }
        self.recompute_grid_layout();

        self.doc = doc;
        self.cursor = 0;
        self.top_row = 0;
        self.selection = None;
        self.selection_anchor = None;
        self.nibble_low = false;
        self.parsed = ParsedDocument::empty();
        self.spans.clear();
        self.expanded_nodes.clear();
        self.open_menu = None;
        self.context_menu = None;
        self.config.record_recent(&path);
        self.save_config();
        self.adopt_unopened_workspace_tab(&path);
        self.tab_title = None;
        self.status_message = format!("Opened {} ({} bytes)", path.display(), self.doc.len());
        append_status_note(&mut self.status_message, bookmark_warning.as_deref());
        self.persist_last_session();
        self.refresh_grid();
        let stats_task = self.refresh_selection_stats();
        Task::batch([
            self.spawn_parse_task(),
            self.spawn_minimap_task(),
            stats_task,
        ])
    }

    fn reload_schemas(&mut self) -> Task<Message> {
        self.schema_registry.clear();
        self.installed_schemas.clear();
        self.schema_load_errors.clear();
        let mut loaded_total = 0usize;
        let mut error_total = 0usize;
        let mut first_error: Option<String> = None;

        if let Some(cfg_dir) = &self.config_dir {
            let user_dir = user_schemas_dir(cfg_dir);
            if user_dir.is_dir() {
                let (loaded, errs) = self.schema_registry.load_dir_lenient_with_paths(&user_dir);
                loaded_total += loaded.len();
                error_total += errs.len();
                first_error = errs
                    .first()
                    .map(|err| without_schema_folder(err, &user_dir).to_owned());
                self.installed_schemas = InstalledSchemaEntry::catalog(loaded);
                self.schema_load_errors = errs;
            }
        }
        if let Some(cli_dir) = &self.cli_schema_dir
            && cli_dir.is_dir()
        {
            let (loaded, errs) = self.schema_registry.load_dir_lenient(cli_dir);
            loaded_total += loaded;
            error_total += errs.len();
            if first_error.is_none() {
                first_error = errs
                    .first()
                    .map(|err| without_schema_folder(err, cli_dir).to_owned());
            }
        }
        if let Some(path) = &self.explicit_schema_path {
            match self.schema_registry.load_file(path) {
                Ok(spec) => {
                    self.explicit_schema = Some(spec);
                    loaded_total += 1;
                }
                Err(err) => {
                    error_total += 1;
                    if first_error.is_none() {
                        first_error = Some(format!("{}: {err}", status_file_name_text(path)));
                    }
                }
            }
        }

        for tab in self
            .tabs_before
            .iter_mut()
            .chain(self.tabs_after.iter_mut())
        {
            if let Some(path) = &tab.explicit_schema_path {
                match self.schema_registry.load_file(path) {
                    Ok(spec) => {
                        tab.explicit_schema = Some(spec);
                        loaded_total += 1;
                    }
                    Err(err) => {
                        error_total += 1;
                        if first_error.is_none() {
                            first_error = Some(format!("{}: {err}", status_file_name_text(path)));
                        }
                    }
                }
            }
            tab.needs_parse = true;
        }
        // Built-ins go last: loaded schemas replace them by id and are matched first.
        self.builtin_schemas = append_builtin_schemas(&mut self.schema_registry);
        let builtin_total = self.builtin_schemas.len();
        // A schema picked from the parser list (a built-in or `--schema` dir schema) has no
        // file to reload: look it up again by id, so a schema that now has that id is used,
        // and fall back to auto-detect if none does.
        let registry = &self.schema_registry;
        let refresh = |schema: &mut Option<Arc<SchemaSpec>>, path: &Option<PathBuf>| {
            if path.is_none()
                && let Some(spec) = schema.as_ref()
            {
                *schema = registry.find_by_id(&spec.id);
            }
        };
        refresh(&mut self.explicit_schema, &self.explicit_schema_path);
        for tab in self
            .tabs_before
            .iter_mut()
            .chain(self.tabs_after.iter_mut())
        {
            refresh(&mut tab.explicit_schema, &tab.explicit_schema_path);
        }

        self.status_message = if let Some(err) = first_error {
            format!(
                "Reloaded {loaded_total} schema(s) + {builtin_total} built-in ({error_total} error(s)): {}",
                error_text_within(&err, 96)
            )
        } else {
            format!("Reloaded {loaded_total} schema(s) + {builtin_total} built-in")
        };
        self.spawn_parse_task()
    }

    /// After [`Self::reload_schemas`]: a note on why the schema in `dest`, a file just written to
    /// the user schema folder, is not in effect, starting with ", but". The reload may have refused
    /// the file (as when the folder's files are past their 16 MiB total), or a file that loads
    /// after it may hold a schema with the same `id`, which then replaces it.
    fn schema_file_not_in_effect(&self, dest: &Path) -> Option<String> {
        // A file the reload registered did load, whatever the errors of other files say: one
        // named `<dest>: x.toml` gives an error that starts like one for `dest`.
        if let Some(at) = self.installed_schemas.iter().position(|e| e.path == dest) {
            let id = &self.installed_schemas[at].id;
            let later = self.installed_schemas[at + 1..]
                .iter()
                .find(|e| &e.id == id)?;
            return Some(format!(
                ", but {} holds a schema with the same id '{id}' and is used instead",
                status_file_name_text(&later.path)
            ));
        }
        let prefix = format!("{}: ", dest.display());
        self.schema_load_errors
            .iter()
            .find_map(|err| err.strip_prefix(prefix.as_str()))
            .map(|err| format!(", but it did not load: {}", status_error_text(&err)))
    }

    /// After [`Self::reload_schemas`]: its status message, as a note for the status message of
    /// the change it was run for, when it reported errors (as for a schema that a new file put
    /// past the folder's 16 MiB total).
    fn reload_errors_note(&self) -> String {
        if self.status_message.contains("error(s)") {
            format!("; {}", self.status_message)
        } else {
            String::new()
        }
    }

    fn install_schema_file(&mut self, src: &Path) -> Task<Message> {
        // Copy the text that was validated, read once under the schema size limit: reading the
        // file again could copy something else, of any size.
        let (spec, content) = match SchemaSpec::from_file_with_source(src) {
            Ok(loaded) => loaded,
            Err(err) => {
                self.status_message =
                    format!("Schema validation failed: {}", status_error_text(&err));
                return Task::none();
            }
        };
        let Some(cfg_dir) = &self.config_dir else {
            self.status_message = "User config directory unavailable".to_owned();
            return Task::none();
        };
        let user_dir = user_schemas_dir(cfg_dir);
        if let Err(err) = std::fs::create_dir_all(&user_dir) {
            self.status_message = format!("Failed to create {}: {err}", user_dir.display());
            return Task::none();
        }
        let file_stem = sanitize_schema_filename(&spec.id);
        let dest = user_dir.join(format!("{file_stem}.toml"));
        if let Err(err) = std::fs::write(&dest, content.as_bytes()) {
            self.status_message = format!("Failed to write {}: {err}", dest.display());
            return Task::none();
        }
        let detect_note = spec.auto_detect_summary();
        let warn_suffix = if !spec.has_auto_detect_rules() {
            " (add `magic` or `extensions` to auto-detect)"
        } else {
            ""
        };
        let task = self.reload_schemas();
        let installed = format!("Installed schema '{}' -> {}", spec.name, dest.display());
        self.status_message = match self.schema_file_not_in_effect(&dest) {
            Some(note) => format!("{installed}{note}"),
            None => format!(
                "{installed} ({detect_note}){warn_suffix}{}",
                self.reload_errors_note()
            ),
        };
        task
    }

    fn import_ksy_schema_file(&mut self, src: &Path) -> Task<Message> {
        let report = match import_ksy_file(src) {
            Ok(r) => r,
            Err(err) => {
                self.status_message =
                    format!("Kaitai .ksy import failed: {}", status_error_text(&err));
                return Task::none();
            }
        };
        let Some(cfg_dir) = &self.config_dir else {
            self.status_message = "User config directory unavailable".to_owned();
            return Task::none();
        };
        let user_dir = user_schemas_dir(cfg_dir);
        if let Err(err) = std::fs::create_dir_all(&user_dir) {
            self.status_message = format!("Failed to create {}: {err}", user_dir.display());
            return Task::none();
        }
        let base_stem = sanitize_schema_filename(&report.id);
        let mut stem = base_stem.clone();
        let mut suffix = 2usize;
        while user_dir.join(format!("{stem}.toml")).exists() {
            stem = format!("{base_stem}-{suffix}");
            suffix += 1;
        }
        let dest = user_dir.join(format!("{stem}.toml"));
        if let Err(err) = std::fs::write(&dest, report.toml.as_bytes()) {
            self.status_message = format!("Failed to write {}: {err}", dest.display());
            return Task::none();
        }
        self.last_ksy_warnings = report.warnings.clone();
        let task = self.reload_schemas();
        let warn_note = if let Some(first_w) = report.warnings.first() {
            if report.warnings.len() == 1 {
                format!(" (note: {})", truncate_chars(first_w, 60))
            } else {
                format!(
                    " ({} notes: {})",
                    report.warnings.len(),
                    truncate_chars(first_w, 50)
                )
            }
        } else {
            String::new()
        };
        let imported = format!(
            "Imported .ksy '{}' ({} fields) -> {}",
            report.name,
            report.field_count,
            dest.display()
        );
        self.status_message = match self.schema_file_not_in_effect(&dest) {
            Some(note) => format!("{imported}{note}"),
            None => format!("{imported}{warn_note}{}", self.reload_errors_note()),
        };
        task
    }

    fn export_hex_dump_to_file(&mut self, dest: &Path) -> Task<Message> {
        if self.doc.is_empty() {
            self.status_message = "Document is empty; nothing to export".to_owned();
            return Task::none();
        }
        let (start, req_len) = if let Some((a, b)) = self.selection {
            let s = a.min(b);
            let e = a.max(b);
            (s, e.saturating_sub(s).saturating_add(1))
        } else {
            (0, self.doc.len())
        };
        let doc_len = self.doc.len();
        if start >= doc_len || req_len == 0 {
            self.status_message = "Nothing selected to export".to_owned();
            return Task::none();
        }
        let clamped_len = req_len.min(doc_len - start);
        let markdown = dest
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("md"));
        let opts = HexDumpOptions {
            bytes_per_row: self.grid_config.bytes_per_row,
            group_size: self.grid_config.effective_byte_group(),
            base_address: self.base_address.wrapping_add(start),
            lowercase_hex: self.grid_config.lowercase_hex,
            markdown,
        };

        if self.refuse_while_saving_or_replacing("exporting a hex dump") {
            return Task::none();
        }
        if let Some(prev) = self.active_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        self.op_gen = self.op_gen.saturating_add(1);
        let generation = self.op_gen;
        let cancel = Arc::new(AtomicBool::new(false));
        self.active_cancel = Some(Arc::clone(&cancel));
        let snap = self.doc.snapshot();
        let dest_path = dest.to_path_buf();
        self.active_progress = Some(OpProgress {
            label: "Exporting Hex Dump".to_owned(),
            current: 0,
            total: clamped_len,
        });
        self.status_message = format!("Exporting {clamped_len} byte(s)...");

        Task::stream(stream::channel(32, async move |mut sender| {
            let (done_tx, done_rx) = oneshot::channel();
            let mut progress_tx = sender.clone();

            std::thread::spawn(move || {
                let mut last_sent = Instant::now() - Duration::from_secs(1);
                let res = run_hex_dump_export_sync(
                    &snap,
                    start,
                    clamped_len,
                    opts,
                    &dest_path,
                    &cancel,
                    |done, total| {
                        if last_sent.elapsed() >= Duration::from_millis(40) {
                            last_sent = Instant::now();
                            let _ = progress_tx
                                .try_send(Message::SearchProgress(generation, done, total));
                        }
                    },
                );
                let (bytes_len, result) = match res {
                    Ok(written) => (written, Ok(())),
                    Err(err) => (clamped_len, Err(err)),
                };
                let _ = done_tx.send(Message::HexDumpExportCompleted {
                    generation,
                    path: dest_path,
                    bytes_len,
                    markdown,
                    result,
                });
            });

            if let Ok(done_msg) = done_rx.await {
                let _ = sender.send(done_msg).await;
            }
        }))
    }

    fn remove_installed_schema(&mut self, path: &Path) -> Task<Message> {
        let Some(cfg_dir) = &self.config_dir else {
            self.status_message = "User config directory unavailable".to_owned();
            return Task::none();
        };
        let user_dir = user_schemas_dir(cfg_dir);
        let is_user_toml = path.parent() == Some(user_dir.as_path())
            && path
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("toml"));
        if !is_user_toml {
            self.status_message = "Refused to remove file outside user schemas folder".to_owned();
            return Task::none();
        }
        let removed_name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("schema.toml")
            .to_owned();
        if let Err(err) = std::fs::remove_file(path) {
            self.status_message = format!("Failed to remove {removed_name}: {err}");
            return Task::none();
        }
        if self.explicit_schema_path.as_deref() == Some(path) {
            self.explicit_schema = None;
            self.explicit_schema_path = None;
        }
        for tab in self
            .tabs_before
            .iter_mut()
            .chain(self.tabs_after.iter_mut())
        {
            if tab.explicit_schema_path.as_deref() == Some(path) {
                tab.explicit_schema = None;
                tab.explicit_schema_path = None;
                tab.needs_parse = true;
            }
        }
        let task = self.reload_schemas();
        self.status_message = format!("Removed user schema {removed_name}");
        task
    }

    fn create_starter_schema_from_file(&mut self) -> Task<Message> {
        let Some(cfg_dir) = &self.config_dir else {
            self.status_message = "User config directory unavailable".to_owned();
            return Task::none();
        };
        let user_dir = user_schemas_dir(cfg_dir);
        if let Err(err) = std::fs::create_dir_all(&user_dir) {
            self.status_message = format!("Failed to create {}: {err}", user_dir.display());
            return Task::none();
        }

        let display_name = {
            let typed = self.schema_create_name.trim();
            if !typed.is_empty() {
                typed.to_owned()
            } else if let Some(stem) = self
                .doc
                .path()
                .and_then(|p| p.file_stem())
                .and_then(|s| s.to_str())
            {
                format!("{stem} Format")
            } else {
                "Custom Format".to_owned()
            }
        };

        let base_id = sanitize_schema_filename(&display_name.to_ascii_lowercase());
        let mut id = base_id.clone();
        let mut idx = 2usize;
        while user_dir.join(format!("{id}.toml")).exists() {
            id = format!("{base_id}-{idx}");
            idx += 1;
        }

        let (magic_offset, magic_bytes) = if let Some((a, b)) = self.selection {
            let start = a.min(b);
            let len = b.max(a).saturating_sub(start).saturating_add(1);
            if (1..=16).contains(&len) {
                (
                    start,
                    self.doc.read_vec(start, len as usize).unwrap_or_default(),
                )
            } else {
                let n = self.doc.len().min(4) as usize;
                (0, self.doc.read_vec(0, n).unwrap_or_default())
            }
        } else {
            let n = self.doc.len().min(4) as usize;
            (0, self.doc.read_vec(0, n).unwrap_or_default())
        };

        let extension = self
            .doc
            .path()
            .and_then(|p| p.extension())
            .and_then(|e| e.to_str());
        let endian = match self.endianness {
            Endianness::Little => SchemaEndian::Little,
            Endianness::Big => SchemaEndian::Big,
        };
        let override_builtin = nybble_formats::sniff(&self.doc) != FormatKind::Unknown;

        let toml_txt = generate_starter_schema_toml(
            &display_name,
            &id,
            magic_offset,
            &magic_bytes,
            extension,
            endian,
            override_builtin,
        );
        if let Err(err) = SchemaSpec::from_toml(&toml_txt) {
            self.status_message = format!("Starter schema error: {}", status_error_text(&err));
            return Task::none();
        }
        let dest = user_dir.join(format!("{id}.toml"));
        if let Err(err) = std::fs::write(&dest, toml_txt.as_bytes()) {
            self.status_message = format!("Failed to write {}: {err}", dest.display());
            return Task::none();
        }
        self.schema_create_name.clear();
        let task = self.reload_schemas();
        let created = format!(
            "Created starter schema '{display_name}' -> {}",
            dest.display()
        );
        self.status_message = match self.schema_file_not_in_effect(&dest) {
            Some(note) => format!("{created}{note}"),
            None => format!(
                "{created} (auto-detect enabled){}",
                self.reload_errors_note()
            ),
        };
        task
    }

    fn save_config(&self) {
        if let Some(dir) = &self.config_dir {
            let _ = self.config.save_to_dir(dir);
        }
    }

    fn execute_pending_action(&mut self, action: PendingAction) -> Task<Message> {
        self.continue_pending_action(action, false)
    }

    /// Closes the window `id`, or first asks whether to save the changes of the first tab
    /// that has unsaved changes, switching to it.
    fn close_window_or_ask_to_save(&mut self, id: window::Id) -> Task<Message> {
        if let Some(dirty_idx) = self.first_dirty_tab_index() {
            let switch_task = if dirty_idx != self.active_tab_index() {
                self.switch_to_tab(dirty_idx)
            } else {
                Task::none()
            };
            self.pending_confirm = Some(PendingAction::CloseWindow(id));
            self.recompute_grid_layout();
            self.status_message = "Save changes before closing?".to_owned();
            switch_task
        } else {
            self.persist_last_session();
            window::close(id)
        }
    }

    fn continue_pending_action(&mut self, action: PendingAction, discarded: bool) -> Task<Message> {
        match action {
            PendingAction::CloseWindow(id) => {
                if self.doc.is_dirty() {
                    if self.tab_count() > 1 {
                        self.doc.revert_in_memory();
                    } else {
                        self.persist_last_session();
                        return window::close(id);
                    }
                }
                self.close_window_or_ask_to_save(id)
            }
            PendingAction::CloseTab(idx) => self.close_tab_now(idx),
            PendingAction::OpenPath(path) => {
                let ro = self.config.default_read_only;
                self.load_file_now(path, ro)
            }
            PendingAction::OpenDialog => pick_open_file_task(),
            PendingAction::OpenWorkspaceDialog => {
                if discarded {
                    if self.doc.is_dirty() && self.tab_count() > 1 {
                        let active = self.active_tab_index();
                        let _ = self.close_tab_now(active);
                        if let Some(dirty_idx) = self.first_dirty_tab_index() {
                            let switch_task = if dirty_idx != self.active_tab_index() {
                                self.switch_to_tab(dirty_idx)
                            } else {
                                Task::none()
                            };
                            self.pending_confirm = Some(PendingAction::OpenWorkspaceDialog);
                            self.recompute_grid_layout();
                            self.status_message =
                                "Save changes before opening workspace?".to_owned();
                            return switch_task;
                        }
                    }
                } else if let Some(dirty_idx) = self.first_dirty_tab_index() {
                    let switch_task = if dirty_idx != self.active_tab_index() {
                        self.switch_to_tab(dirty_idx)
                    } else {
                        Task::none()
                    };
                    self.pending_confirm = Some(PendingAction::OpenWorkspaceDialog);
                    self.recompute_grid_layout();
                    self.status_message = "Save changes before opening workspace?".to_owned();
                    return switch_task;
                }
                pick_open_workspace_task()
            }
            PendingAction::OpenWorkspacePath(path) => {
                // Checked again before any tab is closed: the file may have changed while the user
                // answered the prompt.
                if let Err(err) = self.check_workspace_loadable(&path) {
                    self.status_message = err;
                    return Task::none();
                }
                if discarded {
                    if self.doc.is_dirty() && self.tab_count() > 1 {
                        let active = self.active_tab_index();
                        let _ = self.close_tab_now(active);
                        if let Some(dirty_idx) = self.first_dirty_tab_index() {
                            let switch_task = if dirty_idx != self.active_tab_index() {
                                self.switch_to_tab(dirty_idx)
                            } else {
                                Task::none()
                            };
                            self.pending_confirm = Some(PendingAction::OpenWorkspacePath(path));
                            self.recompute_grid_layout();
                            self.status_message =
                                "Save changes before opening workspace?".to_owned();
                            return switch_task;
                        }
                    }
                } else if let Some(dirty_idx) = self.first_dirty_tab_index() {
                    let switch_task = if dirty_idx != self.active_tab_index() {
                        self.switch_to_tab(dirty_idx)
                    } else {
                        Task::none()
                    };
                    self.pending_confirm = Some(PendingAction::OpenWorkspacePath(path));
                    self.recompute_grid_layout();
                    self.status_message = "Save changes before opening workspace?".to_owned();
                    return switch_task;
                }
                let (_, ws_task) = self.load_workspace_now(&path);
                ws_task
            }
            PendingAction::RevertToSaved => self.perform_revert_to_saved(),
        }
    }

    fn perform_undo(&mut self) -> Task<Message> {
        self.inspector_edit = None;
        if let Some(hint) = self.doc.undo() {
            self.cursor = hint.min(self.doc.len().saturating_sub(1));
            self.selection = None;
            self.selection_anchor = None;
            self.nibble_low = false;
            self.top_row = self.top_row.min(self.max_top_row());
            self.ensure_cursor_visible();
            self.refresh_grid();
            self.status_message = "Undo applied".to_owned();
            return self.after_doc_edit_tasks();
        }
        Task::none()
    }

    fn perform_redo(&mut self) -> Task<Message> {
        self.inspector_edit = None;
        if let Some(hint) = self.doc.redo() {
            self.cursor = hint.min(self.doc.len().saturating_sub(1));
            self.selection = None;
            self.selection_anchor = None;
            self.nibble_low = false;
            self.top_row = self.top_row.min(self.max_top_row());
            self.ensure_cursor_visible();
            self.refresh_grid();
            self.status_message = "Redo applied".to_owned();
            return self.after_doc_edit_tasks();
        }
        Task::none()
    }

    fn close_diff_session(&mut self) {
        if let Some(mut diff) = self.diff.take()
            && let Some(flag) = diff.diff_cancel.take()
        {
            flag.store(true, Ordering::Relaxed);
        }
        if self
            .active_progress
            .as_ref()
            .is_some_and(|p| p.label.starts_with("Diffing"))
        {
            self.active_progress = None;
        }
        self.recompute_grid_layout();
        self.refresh_grid();
    }

    fn after_doc_edit_tasks(&mut self) -> Task<Message> {
        self.clear_integrity_checklist();
        self.find_results = None;
        self.extracted_strings = None;
        self.crc_result = None;
        self.node_edit = None;
        self.inspector_edit = None;
        let parse_task = self.spawn_parse_task();
        let stats_task = self.refresh_selection_stats();
        let minimap_task = self.spawn_minimap_task();
        if self.diff.is_some() {
            Task::batch([parse_task, stats_task, minimap_task, self.spawn_diff_task()])
        } else {
            Task::batch([parse_task, stats_task, minimap_task])
        }
    }

    /// Returns the match of `query` that starts at `start`, as the range a search selects.
    fn match_at(&self, query: &SearchQuery, start: u64) -> Option<(u64, u64)> {
        let max_len = match query {
            SearchQuery::Regex { .. } => nybble_core::MAX_REGEX_MATCH_BYTES,
            // Ignoring case, a character can take up to four bytes where the query has one.
            SearchQuery::Utf8 {
                case_sensitive: false,
                ..
            } => query.match_byte_len().saturating_mul(4),
            _ => query.match_byte_len(),
        };
        let window = SliceSource::from(self.doc.read_vec(start, max_len).ok()?);
        let hit = search_next_match(&window, query, 0, &AtomicBool::new(false), |_| {})
            .ok()
            .flatten()
            .filter(|hit| hit.offset == 0 && hit.len > 0)?;
        let end = start.saturating_add(hit.len as u64 - 1);
        Some((start, end.min(self.doc.len() - 1)))
    }

    /// Replaces the selection if it is exactly a match of the search text, or a match that starts
    /// at the cursor if nothing is selected, and searches for the next one. Otherwise changes
    /// nothing and searches from there, so that the match it finds is selected for the next call.
    /// Without a search text, replaces the selection or overwrites at the cursor.
    fn perform_replace_current(&mut self) -> Task<Message> {
        if self.doc.read_only() {
            self.status_message = "Read-only mode: replace disabled".to_owned();
            return Task::none();
        }
        let replacement = match self.parse_replace_bytes() {
            Ok(b) => b,
            Err(e) => {
                self.status_message = e;
                return Task::none();
            }
        };

        let search_active = !self.search_input.is_empty();
        let selected = self.selection.map(|(a, b)| (a.min(b), a.max(b)));
        let start = selected.map_or(self.cursor, |(start, _)| start);
        let target = if search_active {
            let query = match self.build_search_query() {
                Ok(q) => q,
                Err(e) => {
                    self.status_message = e;
                    return Task::none();
                }
            };
            let found = self
                .match_at(&query, start)
                .filter(|&found| selected.is_none_or(|sel| sel == found));
            if found.is_none() {
                return self.start_search_from(SearchDirection::Forward, start);
            }
            found
        } else {
            selected
        };

        let edit = match target {
            Some((start, end)) => self.doc.replace_range(start, end, &replacement),
            None => self.doc.overwrite(start, &replacement),
        };
        if let Err(err) = edit {
            self.status_message = format!("Replace failed: {err}");
            return Task::none();
        }
        let next_search_from = start.saturating_add(replacement.len() as u64);
        self.cursor = next_search_from.min(self.doc.len().saturating_sub(1));

        self.inspector_edit = None;
        self.selection = None;
        self.selection_anchor = None;
        self.nibble_low = false;
        self.top_row = self.top_row.min(self.max_top_row());
        self.ensure_cursor_visible();
        self.refresh_grid();
        self.status_message = format!("Replaced with {} byte(s)", replacement.len());

        let mut tasks = vec![self.after_doc_edit_tasks()];
        if search_active {
            tasks.push(self.start_search_from(SearchDirection::Forward, next_search_from));
        }
        Task::batch(tasks)
    }

    fn start_replace_all(&mut self) -> Task<Message> {
        if self.doc.read_only() {
            self.status_message = "Read-only mode: replace all disabled".to_owned();
            return Task::none();
        }
        let query = match self.build_search_query() {
            Ok(q) => q,
            Err(e) => {
                self.status_message = e;
                return Task::none();
            }
        };
        let replacement = match self.parse_replace_bytes() {
            Ok(b) => b,
            Err(e) => {
                self.status_message = e;
                return Task::none();
            }
        };
        if query.match_byte_len() == 0 {
            self.status_message = "Search pattern must be non-empty".to_owned();
            return Task::none();
        }

        if self.refuse_while_saving_or_replacing("replacing") {
            return Task::none();
        }
        if let Some(prev) = self.active_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        self.op_gen = self.op_gen.saturating_add(1);
        let generation = self.op_gen;
        let revision = self.doc.edit_epoch();
        let cancel = Arc::new(AtomicBool::new(false));
        self.active_cancel = Some(Arc::clone(&cancel));
        let snap = self.doc.snapshot();
        let total = snap.len();
        self.active_progress = Some(OpProgress {
            label: "Replacing".to_owned(),
            current: 0,
            total,
        });
        self.status_message = "Scanning occurrences for Replace All...".to_owned();

        Task::stream(stream::channel(32, async move |mut sender| {
            let (done_tx, done_rx) = oneshot::channel();
            let mut progress_tx = sender.clone();

            std::thread::spawn(move || {
                let mut last_sent = Instant::now() - Duration::from_secs(1);
                let matches =
                    find_matches_to_replace(&snap, &query, MAX_REPLACE_ALL_PLACES, &cancel, |p| {
                        if last_sent.elapsed() >= Duration::from_millis(40) {
                            last_sent = Instant::now();
                            let _ = progress_tx.try_send(Message::SearchProgress(
                                generation,
                                p.scanned_bytes,
                                total,
                            ));
                        }
                    });

                let _ = done_tx.send(Message::ReplaceAllMatchesFound {
                    generation,
                    revision,
                    replacement,
                    matches,
                });
            });

            // Saves wait for it, so a search that died without reporting must not go on for ever.
            let done_msg = done_rx
                .await
                .unwrap_or_else(|_| Message::ReplaceAllMatchesFound {
                    generation,
                    revision,
                    replacement: Vec::new(),
                    matches: Err("Replace All stopped unexpectedly".to_owned()),
                });
            let _ = sender.send(done_msg).await;
        }))
    }

    fn refresh_selection_stats(&mut self) -> Task<Message> {
        let (start, len, explicit_file) = if let Some((a, b)) = self.selection {
            let (s, e) = if a <= b { (a, b) } else { (b, a) };
            (s, e.saturating_sub(s).saturating_add(1), false)
        } else if self.file_stats_requested {
            (0, self.doc.len(), true)
        } else {
            if let Some(cancel) = self.stats_cancel.take() {
                cancel.store(true, Ordering::Relaxed);
            }
            self.stats_gen = self.stats_gen.saturating_add(1);
            self.selection_stats = None;
            self.stats_notice = None;
            self.histogram_hover = None;
            return Task::none();
        };
        let revision = self.doc.edit_epoch();

        if let Some((r, s, l, _)) = &self.selection_stats
            && self.doc_epoch_is_current(*r)
            && *s == start
            && *l == len
        {
            return Task::none();
        }

        if let Some(cancel) = self.stats_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }

        let max_auto = self.config.memory_profile.max_auto_stats_bytes();
        if !explicit_file && len > max_auto {
            self.stats_gen = self.stats_gen.saturating_add(1);
            self.selection_stats = None;
            self.histogram_hover = None;
            self.stats_notice = Some(format!(
                "Selection > {} (auto checksums skipped)",
                fmt_bytes_human(max_auto)
            ));
            return Task::none();
        }

        if len <= SYNC_STATS_THRESHOLD_BYTES {
            self.stats_gen = self.stats_gen.saturating_add(1);
            match compute_selection_stats(&self.doc, start, len, &AtomicBool::new(false)) {
                Ok(stats) => {
                    self.selection_stats = Some((revision, start, len, Box::new(stats)));
                    self.stats_notice = None;
                }
                Err(e) => {
                    self.selection_stats = None;
                    self.histogram_hover = None;
                    self.stats_notice = Some(format!("Stats failed: {e}"));
                }
            }
            return Task::none();
        }

        self.stats_gen = self.stats_gen.saturating_add(1);
        let generation = self.stats_gen;
        let cancel = Arc::new(AtomicBool::new(false));
        self.stats_cancel = Some(Arc::clone(&cancel));
        let snap = self.doc.snapshot();
        self.selection_stats = None;
        self.histogram_hover = None;
        self.stats_notice = Some("Computing checksums...".to_owned());
        Task::perform(
            async move {
                let res = compute_selection_stats(&snap, start, len, &cancel)
                    .map(Box::new)
                    .map_err(|e| e.to_string());
                (generation, revision, start, len, res)
            },
            |(generation, revision, start, len, stats)| Message::SelectionStatsComputed {
                generation,
                revision,
                start,
                len,
                stats,
            },
        )
    }

    fn jump_and_refresh_stats(&mut self, target: u64, sel: Option<(u64, u64)>) -> Task<Message> {
        self.jump_to(target, sel);
        self.refresh_selection_stats()
    }

    fn init_diff_session(
        &mut self,
        right_doc: Document,
        right_label: String,
        is_unsaved_diff: bool,
    ) {
        if let Some(mut prev) = self.diff.take()
            && let Some(flag) = prev.diff_cancel.take()
        {
            flag.store(true, Ordering::Relaxed);
        }
        self.split = None;
        let mut right_renderer = HexGridRenderer::new();
        let right_state = HexGridState {
            top_row: self.top_row,
            cursor: 0,
            selection: None,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
        };
        let right_max = total_rows_for(right_doc.len(), self.grid_config.bytes_per_row)
            .saturating_sub(self.grid_config.visible_rows as u64);
        let right_top_row = self.top_row.min(right_max);
        let mut init_state = right_state;
        init_state.top_row = right_top_row;
        let mut right_cfg = self.grid_config;
        if !is_unsaved_diff {
            right_cfg.base_address = 0;
        }
        let right_rendered_grid = right_renderer.render_with_overlays(
            &right_doc,
            &[],
            GridOverlays {
                palette: GridPalette::for_mode(self.theme_mode),
                ..Default::default()
            },
            &right_cfg,
            &init_state,
        );
        self.diff = Some(DiffSession {
            right_doc,
            right_label,
            is_unsaved_diff,
            right_renderer,
            right_rendered_grid,
            right_top_row,
            right_cursor: 0,
            right_selection: None,
            right_selection_anchor: None,
            right_hovered_point: None,
            right_hovered_offset: None,
            mode: DiffMode::Auto,
            result: None,
            left_diff_spans: Vec::new(),
            right_diff_spans: Vec::new(),
            active_hunk: None,
            hunks_drawer_open: false,
            sync_scroll: true,
            diff_gen: 0,
            diff_left_epoch: self.doc.edit_epoch(),
            diff_cancel: None,
        });
        self.recompute_grid_layout();
        self.refresh_grid();
    }

    fn spawn_diff_task(&mut self) -> Task<Message> {
        let epoch = self.doc.edit_epoch();
        let Some(diff) = &mut self.diff else {
            return Task::none();
        };
        if let Some(prev) = diff.diff_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        diff.diff_gen = diff.diff_gen.saturating_add(1);
        diff.diff_left_epoch = epoch;
        diff.result = None;
        diff.left_diff_spans.clear();
        diff.right_diff_spans.clear();
        diff.active_hunk = None;
        let generation = diff.diff_gen;
        let cancel = Arc::new(AtomicBool::new(false));
        diff.diff_cancel = Some(Arc::clone(&cancel));
        let mode = diff.mode;
        let left_snap = self.doc.snapshot();
        let right_snap = diff.right_doc.snapshot();
        let total = left_snap.len().max(right_snap.len());

        if !self.save_in_progress() && self.active_cancel.is_none() {
            self.active_progress = Some(OpProgress {
                label: "Diffing".to_owned(),
                current: 0,
                total,
            });
        }

        Task::stream(stream::channel(32, async move |mut sender| {
            let (done_tx, done_rx) = oneshot::channel();
            let mut progress_tx = sender.clone();

            std::thread::spawn(move || {
                let mut last_sent = Instant::now() - Duration::from_secs(1);
                let res = diff_sources(
                    &left_snap,
                    &right_snap,
                    DiffOptions {
                        mode,
                        ..DiffOptions::default()
                    },
                    &cancel,
                    |p| {
                        if last_sent.elapsed() >= Duration::from_millis(40) {
                            last_sent = Instant::now();
                            let _ = progress_tx.try_send(Message::DiffProgressUpdate {
                                generation,
                                scanned: p.scanned_bytes,
                                total: p.total_bytes,
                                hunks: p.hunk_count,
                            });
                        }
                    },
                )
                .map_err(|e| e.to_string());

                let _ = done_tx.send(Message::DiffCompleted {
                    generation,
                    result: res,
                });
            });

            if let Ok(done_msg) = done_rx.await {
                let _ = sender.send(done_msg).await;
            }
        }))
    }

    fn jump_diff_hunk(&mut self, forward: bool) -> Task<Message> {
        let Some(diff) = &self.diff else {
            return Task::none();
        };
        let Some(result) = &diff.result else {
            self.status_message = "Diff still computing".to_owned();
            return Task::none();
        };
        if result.hunks.is_empty() {
            self.status_message = "No differing hunks".to_owned();
            return Task::none();
        }

        let target_idx = if forward {
            match diff.active_hunk {
                Some(idx) => (idx + 1) % result.hunks.len(),
                None => result
                    .hunk_at_or_after(self.cursor)
                    .map(|(i, _)| i)
                    .unwrap_or(0),
            }
        } else {
            match diff.active_hunk {
                Some(idx) => {
                    if idx == 0 {
                        result.hunks.len() - 1
                    } else {
                        idx - 1
                    }
                }
                None => result
                    .prev_hunk_before(self.cursor)
                    .map(|(i, _)| i)
                    .unwrap_or(result.hunks.len() - 1),
            }
        };

        self.jump_diff_hunk_index(target_idx)
    }

    fn jump_diff_hunk_index(&mut self, target_idx: usize) -> Task<Message> {
        let Some(diff) = &mut self.diff else {
            return Task::none();
        };
        let Some(result) = &diff.result else {
            self.status_message = "Diff still computing".to_owned();
            return Task::none();
        };
        if target_idx >= result.hunks.len() {
            return Task::none();
        }

        let hunk = result.hunks[target_idx];
        let total_hunks = result.hunks.len();
        diff.active_hunk = Some(target_idx);

        let left_len = self.doc.len();
        self.cursor = if left_len == 0 {
            0
        } else {
            hunk.left_offset.min(left_len - 1)
        };
        self.selection = if hunk.left_len > 0 && left_len > 0 {
            let s = hunk.left_offset.min(left_len - 1);
            let e = hunk
                .left_offset
                .saturating_add(hunk.left_len - 1)
                .min(left_len - 1);
            Some((s, e))
        } else {
            None
        };
        self.selection_anchor = self.selection.map(|(s, _)| s);
        self.nibble_low = false;
        self.inspector_edit = None;
        self.node_edit = None;

        let right_len = diff.right_doc.len();
        diff.right_cursor = if right_len == 0 {
            0
        } else {
            hunk.right_offset.min(right_len - 1)
        };
        diff.right_selection = if hunk.right_len > 0 && right_len > 0 {
            let s = hunk.right_offset.min(right_len - 1);
            let e = hunk
                .right_offset
                .saturating_add(hunk.right_len - 1)
                .min(right_len - 1);
            Some((s, e))
        } else {
            None
        };
        diff.right_selection_anchor = diff.right_selection.map(|(s, _)| s);

        let bpr = self.grid_config.bytes_per_row as u64;
        let vis = self.grid_config.visible_rows as u64;
        let r_row = diff.right_cursor / bpr;
        if r_row < diff.right_top_row {
            diff.right_top_row = r_row;
        } else if r_row >= diff.right_top_row.saturating_add(vis) {
            diff.right_top_row = r_row.saturating_sub(vis.saturating_sub(1));
        }

        self.ensure_cursor_visible();
        self.status_message = format!(
            "Hunk {}/{} ({:?}: L@0x{:X} [{} B] vs R@0x{:X} [{} B])",
            target_idx + 1,
            total_hunks,
            hunk.kind,
            hunk.left_offset,
            hunk.left_len,
            hunk.right_offset,
            hunk.right_len
        );
        self.refresh_grid();
        self.refresh_right_grid();
        self.refresh_selection_stats()
    }

    fn merge_diff_hunk_to_left(&mut self, idx: usize) -> Task<Message> {
        if self.doc.read_only() {
            self.status_message = "Read-only mode: cannot merge hunk into left document".to_owned();
            return Task::none();
        }
        let (hunk, right_bytes) = {
            let Some(diff) = &self.diff else {
                return Task::none();
            };
            if !self.doc_epoch_is_current(diff.diff_left_epoch) {
                self.status_message = "Diff is stale; waiting for recompute".to_owned();
                return Task::none();
            }
            let Some(res) = &diff.result else {
                self.status_message = "Diff still computing".to_owned();
                return Task::none();
            };
            let Some(&hunk) = res.hunks.get(idx) else {
                return Task::none();
            };
            if hunk.right_len > 16 * 1024 * 1024 {
                self.status_message =
                    "Hunk exceeds 16 MiB merge limit; export or apply patch instead".to_owned();
                return Task::none();
            }
            let bytes = if hunk.right_len > 0 {
                match diff
                    .right_doc
                    .read_vec(hunk.right_offset, hunk.right_len as usize)
                {
                    Ok(b) => {
                        if (b.len() as u64) != hunk.right_len {
                            self.status_message = format!(
                                "Right hunk truncated ({} of {} bytes read)",
                                b.len(),
                                hunk.right_len
                            );
                            return Task::none();
                        }
                        b
                    }
                    Err(err) => {
                        self.status_message = format!("Read right hunk failed: {err}");
                        return Task::none();
                    }
                }
            } else {
                Vec::new()
            };
            (hunk, bytes)
        };

        let res = match (hunk.left_len > 0, hunk.right_len > 0) {
            (true, true) => self.doc.replace_range(
                hunk.left_offset,
                hunk.left_offset.saturating_add(hunk.left_len - 1),
                &right_bytes,
            ),
            (false, true) => self.doc.insert(hunk.left_offset, &right_bytes),
            (true, false) => self.doc.delete(hunk.left_offset, hunk.left_len),
            (false, false) => return Task::none(),
        };
        if let Err(err) = res {
            self.status_message = format!("Merge hunk failed: {err}");
            return Task::none();
        }

        let new_len = self.doc.len();
        self.cursor = if new_len == 0 {
            0
        } else {
            hunk.left_offset.min(new_len - 1)
        };
        self.selection = if !right_bytes.is_empty() && new_len > 0 {
            let s = hunk.left_offset.min(new_len - 1);
            let e = s
                .saturating_add(right_bytes.len() as u64 - 1)
                .min(new_len - 1);
            Some((s, e))
        } else {
            None
        };
        self.selection_anchor = self.selection.map(|(s, _)| s);
        self.nibble_low = false;
        self.top_row = self.top_row.min(self.max_top_row());
        self.ensure_cursor_visible();
        self.refresh_grid();
        self.status_message = format!(
            "Merged hunk #{} -> Left (L@0x{:X}, {} -> {} B)",
            idx + 1,
            hunk.left_offset,
            hunk.left_len,
            right_bytes.len()
        );
        self.after_doc_edit_tasks()
    }

    fn start_patch_export(&mut self, format: PatchFormat, path: PathBuf) -> Task<Message> {
        let (source_snap, target_snap, cached_diff) = match &self.diff {
            Some(diff) if !diff.is_unsaved_diff => (
                self.doc.snapshot(),
                diff.right_doc.snapshot(),
                if self.doc_epoch_is_current(diff.diff_left_epoch) {
                    diff.result.clone()
                } else {
                    None
                },
            ),
            _ => (self.doc.original_snapshot(), self.doc.snapshot(), None),
        };

        if self.refuse_while_saving_or_replacing("exporting a patch") {
            return Task::none();
        }
        if let Some(prev) = self.active_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        self.op_gen = self.op_gen.saturating_add(1);
        let generation = self.op_gen;
        let cancel = Arc::new(AtomicBool::new(false));
        self.active_cancel = Some(Arc::clone(&cancel));
        self.active_progress = Some(OpProgress {
            label: "Exporting Patch".to_owned(),
            current: 0,
            total: target_snap.len(),
        });
        self.status_message = format!("Exporting {} patch...", format.display_name());

        Task::perform(
            async move {
                let (done_tx, done_rx) = oneshot::channel();
                std::thread::spawn(move || {
                    let mut bytes_len = 0usize;
                    let patch_res = match &cached_diff {
                        Some(diff) => export_patch_from_diff(
                            &source_snap,
                            &target_snap,
                            diff,
                            format,
                            &cancel,
                        ),
                        None => export_patch(&source_snap, &target_snap, format, &cancel),
                    };
                    let write_res = match patch_res {
                        Ok(bytes) => {
                            bytes_len = bytes.len();
                            write_bytes_atomic(&path, &bytes)
                                .map_err(|e| format!("Patch write failed: {e}"))
                        }
                        Err(e) => Err(format!("Patch export failed: {e}")),
                    };
                    let _ = done_tx.send((generation, path, format, bytes_len, write_res));
                });

                done_rx.await.unwrap_or_else(|_| {
                    (
                        generation,
                        PathBuf::new(),
                        format,
                        0,
                        Err("Patch export worker exited unexpectedly".to_owned()),
                    )
                })
            },
            |(generation, path, format, bytes_len, result)| Message::PatchExportCompleted {
                generation,
                path,
                format,
                bytes_len,
                result,
            },
        )
    }

    fn apply_patch_file(&mut self, path: &Path) -> Task<Message> {
        if self.doc.read_only() {
            self.status_message = "Read-only mode: cannot apply patch".to_owned();
            return Task::none();
        }
        match std::fs::metadata(path) {
            Ok(meta) if meta.len() > MAX_PATCH_OUTPUT_BYTES => {
                self.status_message = format!(
                    "Patch file exceeds {} byte import limit",
                    MAX_PATCH_OUTPUT_BYTES
                );
                return Task::none();
            }
            Ok(_) => {}
            Err(e) => {
                self.status_message = format!("Patch read failed: {e}");
                return Task::none();
            }
        }
        let raw = match nybble_core::patch::read_patch_file(path) {
            Ok(b) => b,
            Err(e) => {
                self.status_message = format!("Patch read failed: {e}");
                return Task::none();
            }
        };
        let Some(fmt) = PatchFormat::from_path(path).or_else(|| PatchFormat::detect(&raw)) else {
            self.status_message = "Unrecognized patch file format".to_owned();
            return Task::none();
        };
        let snap = self.doc.snapshot();
        let patched = match apply_patch(&snap, &raw, fmt) {
            Ok(out) => out,
            Err(e) => {
                // The error can quote text of the patch file, such as a hunk span.
                self.status_message = format!(
                    "Apply {} patch failed: {}",
                    fmt.display_name(),
                    status_error_text(&e)
                );
                return Task::none();
            }
        };
        if let Err(e) = self.doc.replace_all(&patched) {
            self.status_message = format!("Patch apply failed: {e}");
            return Task::none();
        }
        self.cursor = self.cursor.min(self.doc.len().saturating_sub(1));
        self.selection = None;
        self.selection_anchor = None;
        self.nibble_low = false;
        self.inspector_edit = None;
        self.top_row = self.top_row.min(self.max_top_row());
        self.ensure_cursor_visible();
        self.refresh_grid();
        self.status_message = format!(
            "Applied {} patch ({} -> {} B)",
            fmt.display_name(),
            snap.len(),
            self.doc.len()
        );
        self.after_doc_edit_tasks()
    }

    fn build_active_layout_export(&self, format: LayoutExportFormat) -> Result<String, String> {
        let doc_path = self.doc.path();
        let active_schema = self.explicit_schema.clone().or_else(|| {
            if self.explicit_format.is_none() {
                self.schema_registry
                    .find_override_matching(&self.doc, doc_path)
                    .or_else(|| {
                        if nybble_formats::sniff(&self.doc) == FormatKind::Unknown {
                            self.schema_registry
                                .find_matching_for_path(&self.doc, doc_path)
                        } else {
                            None
                        }
                    })
            } else {
                None
            }
        });
        let mut parsed = self.parsed.clone();
        if parsed.roots.is_empty() && !self.doc.is_empty() {
            parsed = parse_document_for_path(
                &self.doc,
                doc_path,
                self.explicit_format,
                active_schema.as_deref(),
                &self.schema_registry,
            );
        }
        parsed.expand_to_depth(&self.doc, 2, 1024);
        if parsed.roots.is_empty() && active_schema.is_none() {
            return Err("No parsed structure or active schema to export".to_owned());
        }
        let name = tab_label(&self.doc, self.tab_title.as_deref());
        Ok(export_layout(
            &parsed,
            active_schema.as_deref(),
            &name,
            format,
        ))
    }

    fn scan_active_integrity(&self) -> IntegrityReport {
        scan_integrity(
            &self.doc,
            self.doc.path(),
            self.explicit_format,
            self.explicit_schema.as_deref(),
            &self.schema_registry,
        )
    }

    /// Returns `true`, saying so in the status bar, if a save must not start because Replace All
    /// is running. Otherwise runs the pre-save integrity check, if it is on and there are edits
    /// to save. If it finds issues, opens the checklist, which goes on with the save to `target`,
    /// and returns `true`.
    fn pre_save_check_stops(&mut self, target: IntegrityChecklistTarget) -> bool {
        self.save_not_checked = None;
        if self.replace_all_in_progress() {
            self.after_save_action = None;
            self.status_message = "Wait for Replace All to finish before saving".to_owned();
            return true;
        }
        if !self.config.pre_save_integrity_check || self.doc.read_only() || !self.doc.is_dirty() {
            return false;
        }
        let report = self.scan_active_integrity();
        self.save_not_checked = not_checked_note(&report);
        if report.issues.is_empty() {
            return false;
        }
        let count = report.issues.len();
        self.open_integrity_checklist(report.issues, target);
        self.status_message = format!("Pre-save check found {count} integrity issue(s)");
        append_status_note(&mut self.status_message, self.save_not_checked.as_deref());
        true
    }

    fn open_integrity_checklist(
        &mut self,
        issues: Vec<IntegrityIssue>,
        target: IntegrityChecklistTarget,
    ) {
        self.open_menu = None;
        self.context_menu = None;
        self.command_palette_open = false;
        self.schema_manager_open = false;
        self.settings_open = false;
        if matches!(target, IntegrityChecklistTarget::ManualOnly) {
            self.after_save_action = None;
        }
        let selected = vec![true; issues.len()];
        self.integrity_checklist = Some(IntegrityChecklistState {
            issues,
            selected,
            target,
        });
    }

    fn perform_save(&mut self) -> Task<Message> {
        if self.doc.read_only() {
            self.status_message = "Document is read-only; use Save As".to_owned();
            self.after_save_action = None;
            return Task::none();
        }
        let Some(_path) = self.doc.path() else {
            return pick_save_file_task();
        };

        if self.pre_save_check_stops(IntegrityChecklistTarget::SaveExisting) {
            return Task::none();
        }

        self.perform_save_direct()
    }

    fn perform_save_direct(&mut self) -> Task<Message> {
        if self.doc.read_only() {
            self.status_message = "Document is read-only; use Save As".to_owned();
            self.after_save_action = None;
            return Task::none();
        }
        let Some(path) = self.doc.path().map(|p| p.to_path_buf()) else {
            return pick_save_file_task();
        };
        if self.save_in_progress() {
            self.status_message = "Wait for active save to finish before saving again".to_owned();
            return Task::none();
        }

        // Fast synchronous path when Smart patches overwrite-only edits in place, which it
        // does while the path still names the open file, for files of 64 MiB or more, files
        // with other hard links, and files in a directory where no temporary file can be
        // created; otherwise stream the whole buffer in the background.
        let strategy = match self.doc.resolve_save_strategy(SaveStrategy::Smart) {
            Ok(strategy) => strategy,
            Err(e) => {
                self.after_save_action = None;
                self.raise_external_change_banner();
                self.status_message = format!("Save failed: {e}");
                return Task::none();
            }
        };
        if strategy == SaveStrategy::InPlaceOverwrite {
            let epoch_before = self.doc.edit_epoch();
            return match self.doc.save(SaveStrategy::Smart, |_| {}) {
                Ok(strategy) => {
                    self.saved_epoch_alias = Some((epoch_before, self.doc.edit_epoch()));
                    if self.diff.as_ref().is_some_and(|d| d.is_unsaved_diff) {
                        self.close_diff_session();
                    }
                    self.external_change_detected = false;
                    self.config.record_recent(&path);
                    self.save_config();
                    self.recompute_grid_layout();
                    self.refresh_grid();
                    self.status_message = format!("Saved ({strategy:?})");
                    let not_checked = self.save_not_checked.take();
                    append_status_note(&mut self.status_message, not_checked.as_deref());
                    if let Some(action) = self.after_save_action.take() {
                        return self.execute_pending_action(action);
                    }
                    Task::none()
                }
                Err(e) => {
                    self.after_save_action = None;
                    self.status_message = format!("Save failed: {e}");
                    Task::none()
                }
            };
        }

        self.start_streaming_save(path)
    }

    /// Returns `true` if background results computed at `epoch` (a [`Document::edit_epoch`]
    /// value) still describe the active document. A completed save rebinds the document and
    /// bumps its epoch without changing its bytes, so results computed for the state that
    /// was saved stay valid for the saved document until its next change.
    fn doc_epoch_is_current(&self, epoch: u64) -> bool {
        let current = self.doc.edit_epoch();
        epoch == current || self.saved_epoch_alias == Some((epoch, current))
    }

    /// Re-checks how the active document's file changed on disk, recording the kind of
    /// change for the external-change banner; returns `true` if it changed at all.
    fn probe_external_change(&mut self) -> bool {
        self.external_change = self.doc.external_change().unwrap_or_default();
        self.external_change != ExternalChange::None
    }

    /// Shows the external-change banner if the active document's file changed on disk, so a
    /// save refused because of it offers Reload (and Keep where possible).
    fn raise_external_change_banner(&mut self) {
        if self.probe_external_change() && !self.external_change_detected {
            self.external_change_detected = true;
            self.recompute_grid_layout();
        }
    }

    /// Returns `true` while a background save of the active document has not reported back,
    /// even after it was cancelled, since it may still be moving its file into place. Until
    /// then the active document must not be replaced, and no other operation may take over
    /// the operation progress and cancel slot, which would cancel the save or hide it.
    fn save_in_progress(&self) -> bool {
        self.save_in_flight.is_some()
    }

    /// Returns `true` while Replace All is running. A save or another operation could cancel it,
    /// and its own result ("Saved ...") would then hide that nothing was replaced.
    fn replace_all_in_progress(&self) -> bool {
        self.active_progress
            .as_ref()
            .is_some_and(|p| p.label == "Replacing")
    }

    /// Returns `true`, saying so in the status bar, if an operation must not start because a
    /// save or Replace All is in progress; `action` names the operation ("searching").
    fn refuse_while_saving_or_replacing(&mut self, action: &str) -> bool {
        let running = if self.save_in_progress() {
            "active save"
        } else if self.replace_all_in_progress() {
            "Replace All"
        } else {
            return false;
        };
        self.status_message = format!("Wait for {running} to finish before {action}");
        true
    }

    fn start_streaming_save(&mut self, path: PathBuf) -> Task<Message> {
        if self.save_in_progress() {
            self.status_message = "Wait for active save to finish before saving again".to_owned();
            return Task::none();
        }
        if let Some(prev) = self.active_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        self.op_gen = self.op_gen.saturating_add(1);
        let generation = self.op_gen;
        self.save_in_flight = Some(generation);
        let cancel = Arc::new(AtomicBool::new(false));
        self.active_cancel = Some(Arc::clone(&cancel));
        let snap = self.doc.snapshot();
        let total = snap.len();
        let saved_epoch = self.doc.edit_epoch();

        self.active_progress = Some(OpProgress {
            label: "Saving".to_owned(),
            current: 0,
            total,
        });
        self.status_message = format!("Saving {}...", path.display());

        Task::stream(stream::channel(32, async move |mut sender| {
            let (done_tx, done_rx) = oneshot::channel();
            let mut progress_tx = sender.clone();
            let dest = path.clone();

            std::thread::spawn(move || {
                let mut last_sent = Instant::now() - Duration::from_secs(1);
                let result = snap
                    .write_atomic_to_path(&dest, &cancel, |p| {
                        if last_sent.elapsed() >= Duration::from_millis(40) {
                            last_sent = Instant::now();
                            let _ = progress_tx.try_send(Message::SaveProgress {
                                generation,
                                written: p.bytes_written,
                                total: p.total_bytes,
                            });
                        }
                    })
                    .map_err(|e| format!("Save failed: {e}"));

                let _ = done_tx.send(Message::SaveCompleted {
                    generation,
                    path: dest,
                    saved_epoch,
                    result,
                });
            });

            // A save thread that died without reporting must not leave the save in progress.
            let done_msg = done_rx.await.unwrap_or_else(|_| Message::SaveCompleted {
                generation,
                path,
                saved_epoch,
                result: Err("Save failed: the save stopped unexpectedly".to_owned()),
            });
            let _ = sender.send(done_msg).await;
        }))
    }

    fn move_cursor(&mut self, target: u64, extend_selection: bool) -> Task<Message> {
        let max_cur = if self.edit_mode == EditMode::Insert && !extend_selection {
            self.doc.len()
        } else {
            self.doc.len().saturating_sub(1)
        };
        let next = target.min(max_cur);
        if extend_selection && !self.doc.is_empty() {
            let anchor = self.selection_anchor.unwrap_or(self.cursor);
            self.selection_anchor = Some(anchor);
            self.selection = Some((anchor.min(next), anchor.max(next)));
        } else {
            self.selection = None;
            self.selection_anchor = None;
        }
        self.cursor = next;
        self.nibble_low = false;
        self.inspector_edit = None;
        self.node_edit = None;
        self.ensure_cursor_visible();
        self.refresh_grid();
        self.refresh_selection_stats()
    }

    fn apply_jump_without_history(&mut self, target: u64, sel: Option<(u64, u64)>) {
        let clamped = if self.doc.is_empty() {
            0
        } else {
            target.min(self.doc.len() - 1)
        };
        self.cursor = clamped;
        self.selection = sel;
        self.selection_anchor = sel.map(|(s, _)| s);
        self.nibble_low = false;
        self.inspector_edit = None;
        self.node_edit = None;
        self.ensure_cursor_visible();
        self.refresh_grid();
        if let Some(diff) = &mut self.diff
            && diff.sync_scroll
        {
            let right_max = total_rows_for(diff.right_doc.len(), self.grid_config.bytes_per_row)
                .saturating_sub(self.grid_config.visible_rows as u64);
            diff.right_top_row = self.top_row.min(right_max);
            self.refresh_right_grid();
        }
    }

    fn jump_to(&mut self, target: u64, sel: Option<(u64, u64)>) {
        let clamped = if self.doc.is_empty() {
            0
        } else {
            target.min(self.doc.len() - 1)
        };
        let normalized_sel = if self.doc.is_empty() { None } else { sel };
        if clamped != self.cursor || normalized_sel != self.selection {
            let entry = JumpEntry {
                cursor: self.cursor,
                selection: self.selection,
            };
            if self.nav_back.last() != Some(&entry) {
                self.nav_back.push(entry);
                if self.nav_back.len() > MAX_JUMP_HISTORY {
                    let excess = self.nav_back.len() - MAX_JUMP_HISTORY;
                    self.nav_back.drain(0..excess);
                }
            }
            self.nav_forward.clear();
        }
        self.apply_jump_without_history(clamped, normalized_sel);
    }

    fn navigate_history(&mut self, forward: bool) -> Task<Message> {
        let doc_len = self.doc.len();
        let cur = JumpEntry {
            cursor: self.cursor,
            selection: self.selection,
        };
        let mut jumped_to: Option<(u64, Option<(u64, u64)>)> = None;

        while let Some(target) = if forward {
            self.nav_forward.pop()
        } else {
            self.nav_back.pop()
        } {
            let (clamped_cursor, clamped_sel) = if doc_len == 0 {
                (0, None)
            } else {
                let max_off = doc_len - 1;
                let c = target.cursor.min(max_off);
                let s = target.selection.and_then(|(a, b)| {
                    let lo = a.min(b);
                    if lo > max_off {
                        None
                    } else {
                        Some((a.min(max_off), b.min(max_off)))
                    }
                });
                (c, s)
            };
            if clamped_cursor != self.cursor || clamped_sel != self.selection {
                jumped_to = Some((clamped_cursor, clamped_sel));
                break;
            }
        }

        let Some((clamped_cursor, clamped_sel)) = jumped_to else {
            self.status_message = if forward {
                "No forward jump history".to_owned()
            } else {
                "No jump history".to_owned()
            };
            return Task::none();
        };

        let opp = if forward {
            &mut self.nav_back
        } else {
            &mut self.nav_forward
        };
        if opp.last() != Some(&cur) {
            opp.push(cur);
            if opp.len() > MAX_JUMP_HISTORY {
                let excess = opp.len() - MAX_JUMP_HISTORY;
                opp.drain(0..excess);
            }
        }

        self.apply_jump_without_history(clamped_cursor, clamped_sel);
        self.status_message = if forward {
            format!("Forward to 0x{clamped_cursor:X}")
        } else {
            format!("Back to 0x{clamped_cursor:X}")
        };
        self.refresh_selection_stats()
    }

    fn submit_select_range(&mut self) -> Task<Message> {
        let doc_len = self.doc.len();
        if doc_len == 0 {
            self.status_message = "Cannot select range in an empty document".to_owned();
            return Task::none();
        }
        let start = match resolve_goto_bound(
            &self.select_start_input,
            self.cursor,
            doc_len,
            self.base_address,
            false,
        ) {
            Ok(s) => s,
            Err(err) => {
                self.status_message = format!("Select start error: {}", status_error_text(&err));
                return Task::none();
            }
        };
        let end_inclusive = if self.select_by_end {
            match resolve_goto_bound(
                &self.select_len_input,
                start,
                doc_len,
                self.base_address,
                false,
            ) {
                Ok(end) if end >= start => end,
                Ok(end) => {
                    self.status_message =
                        format!("Select end 0x{end:X} precedes start 0x{start:X}");
                    return Task::none();
                }
                Err(err) => {
                    self.status_message = format!("Select end error: {}", status_error_text(&err));
                    return Task::none();
                }
            }
        } else {
            let len = match parse_u64_arg(self.select_len_input.trim()) {
                Ok(n) if n > 0 => n,
                Ok(_) => {
                    self.status_message = "Select length must be > 0".to_owned();
                    return Task::none();
                }
                Err(err) => {
                    self.status_message =
                        format!("Select length error: {}", status_error_text(&err));
                    return Task::none();
                }
            };
            match start.checked_add(len - 1) {
                Some(end) if end < doc_len => end,
                _ => {
                    self.status_message =
                        format!("Selection 0x{start:X} + {len} exceeds file size {doc_len} B");
                    return Task::none();
                }
            }
        };

        let len = end_inclusive - start + 1;
        self.jump_to(start, Some((start, end_inclusive)));
        self.active_bar = ActiveBar::None;
        self.recompute_grid_layout();
        self.status_message = format!("Selected 0x{start:X}..=0x{end_inclusive:X} ({len} B)");
        self.refresh_selection_stats()
    }

    fn read_pointer_value(&self, offset: u64, width: PointerWidth) -> Option<u64> {
        let len = width.byte_len();
        if offset.checked_add(len as u64)? > self.doc.len() {
            return None;
        }
        let bytes = self.doc.read_vec(offset, len).ok()?;
        match (width, self.endianness) {
            (PointerWidth::U32, Endianness::Little) => {
                Some(u64::from(u32::from_le_bytes(bytes.try_into().ok()?)))
            }
            (PointerWidth::U32, Endianness::Big) => {
                Some(u64::from(u32::from_be_bytes(bytes.try_into().ok()?)))
            }
            (PointerWidth::U64, Endianness::Little) => {
                Some(u64::from_le_bytes(bytes.try_into().ok()?))
            }
            (PointerWidth::U64, Endianness::Big) => {
                Some(u64::from_be_bytes(bytes.try_into().ok()?))
            }
        }
    }

    fn resolve_pointer_target(&self, raw_val: u64) -> Result<(u64, bool), String> {
        let doc_len = self.doc.len();
        if doc_len == 0 {
            return Err("Pointer target invalid in empty document".to_owned());
        }
        if self.base_address != 0
            && raw_val >= self.base_address
            && (raw_val - self.base_address) < doc_len
        {
            return Ok((raw_val - self.base_address, true));
        }
        if raw_val == 0 && self.base_address != 0 {
            return Err("Null pointer 0x0 ignored while virtual base address is active".to_owned());
        }
        if raw_val < doc_len {
            return Ok((raw_val, false));
        }
        Err(format!(
            "Pointer value 0x{raw_val:X} is outside file ({doc_len} B)"
        ))
    }

    fn scroll_by_rows(&mut self, delta: i64) {
        let max_top = self.max_top_row();
        self.top_row = if delta >= 0 {
            self.top_row.saturating_add(delta as u64).min(max_top)
        } else {
            self.top_row.saturating_sub(delta.unsigned_abs())
        };
    }

    fn ensure_cursor_visible(&mut self) {
        let bpr = self.grid_config.bytes_per_row as u64;
        let cur_row = self.cursor / bpr;
        let vis = self.grid_config.visible_rows as u64;
        if cur_row < self.top_row {
            self.top_row = cur_row;
        } else if cur_row >= self.top_row.saturating_add(vis) {
            self.top_row = cur_row.saturating_sub(vis.saturating_sub(1));
        }
    }

    fn apply_scale_factor(&mut self, factor: f32) {
        self.scale_factor = factor;
        let new_scale = if factor >= 1.5 { 2 } else { 1 };
        if self.grid_config.render_scale != new_scale {
            self.grid_config = self.grid_config.with_preserved_flags(
                self.grid_config.bytes_per_row,
                self.grid_config.visible_rows,
                new_scale,
            );
            self.refresh_hover();
            self.refresh_grid();
            self.refresh_right_grid();
        }
    }

    fn recompute_grid_layout(&mut self) {
        let new_rows = visible_rows_for_window(
            self.window_size.height,
            self.active_bar,
            self.config.font_size,
            WindowLayoutFlags {
                has_confirm: self.pending_confirm.is_some(),
                has_external_banner: self.external_change_detected,
                has_watch_banner: self.watch_delta.is_some(),
                has_diff: self.diff.is_some(),
                has_tab_bar: self.tab_count() > 1,
                results_open: self.results_open,
                diff_hunks_open: self.diff.as_ref().is_some_and(|d| d.hunks_drawer_open),
            },
        );
        if new_rows != self.grid_config.visible_rows {
            self.grid_config = self.grid_config.with_preserved_flags(
                self.grid_config.bytes_per_row,
                new_rows,
                self.grid_config.render_scale,
            );
            self.top_row = self.top_row.min(self.max_top_row());
            let max_top = self.max_top_row();
            if let Some(split) = &mut self.split {
                split.top_row = split.top_row.min(max_top);
            }
            if let Some(diff) = &mut self.diff {
                let right_max =
                    total_rows_for(diff.right_doc.len(), self.grid_config.bytes_per_row)
                        .saturating_sub(new_rows as u64);
                diff.right_top_row = diff.right_top_row.min(right_max);
            }
            self.refresh_hover();
            self.refresh_grid();
            self.refresh_right_grid();
        }
    }

    fn refresh_hover(&mut self) {
        self.hovered_offset = self.hovered_point.and_then(|pos| {
            self.renderer
                .hit_test(
                    pos.x,
                    pos.y,
                    &self.grid_config,
                    self.top_row,
                    self.doc.len(),
                )
                .map(|(off, _)| off)
        });
        if let Some(diff) = &mut self.diff {
            diff.right_hovered_offset = diff.right_hovered_point.and_then(|pos| {
                diff.right_renderer
                    .hit_test(
                        pos.x,
                        pos.y,
                        &self.grid_config,
                        diff.right_top_row,
                        diff.right_doc.len(),
                    )
                    .map(|(off, _)| off)
            });
        }
        if let Some(split) = &mut self.split {
            split.hovered_offset = split.hovered_point.and_then(|pos| {
                split
                    .renderer
                    .hit_test(
                        pos.x,
                        pos.y,
                        &self.grid_config,
                        split.top_row,
                        self.doc.len(),
                    )
                    .map(|(off, _)| off)
            });
        }
    }

    fn tab_count(&self) -> usize {
        self.tabs_before.len() + 1 + self.tabs_after.len()
    }

    fn active_tab_index(&self) -> usize {
        self.tabs_before.len()
    }

    fn tab_snapshot_at(&self, index: usize) -> Option<&TabSnapshot> {
        let active = self.active_tab_index();
        if index < active {
            self.tabs_before.get(index)
        } else if index > active {
            self.tabs_after.get(index - active - 1)
        } else {
            None
        }
    }

    fn tab_header_info(&self, index: usize) -> (String, bool, bool) {
        if index == self.active_tab_index() {
            (
                tab_label(&self.doc, self.tab_title.as_deref()),
                self.doc.is_dirty(),
                self.doc.read_only(),
            )
        } else if let Some(tab) = self.tab_snapshot_at(index) {
            (
                tab_label(&tab.doc, tab.tab_title.as_deref()),
                tab.doc.is_dirty(),
                tab.doc.read_only(),
            )
        } else {
            ("Tab".to_owned(), false, false)
        }
    }

    fn is_tab_watched(&self, index: usize) -> bool {
        if index == self.active_tab_index() {
            self.watch_mode
        } else {
            self.tab_snapshot_at(index)
                .is_some_and(|tab| tab.watch_mode)
        }
    }

    fn poll_watched_file(&mut self) -> Task<Message> {
        if !self.watch_mode || self.save_in_progress() {
            return Task::none();
        }
        let Some(path) = self.doc.path().map(|p| p.to_path_buf()) else {
            self.watch_mode = false;
            return Task::none();
        };
        if !self.probe_external_change() {
            return Task::none();
        }
        if self.doc.is_dirty() {
            if !self.external_change_detected {
                self.external_change_detected = true;
                self.recompute_grid_layout();
                self.status_message =
                    "Watch paused: disk file updated, but buffer has unsaved edits (Reload or Keep)"
                        .to_owned();
            }
            return Task::none();
        }

        let ro = self.doc.read_only();
        let Ok(new_doc) = self.open_doc_with_budget(&path, ro) else {
            return Task::none();
        };

        let prev_doc = self.doc.read_only_clone();
        let prev_snap = self.doc.snapshot();
        let new_snap = new_doc.snapshot();
        let saved_cursor = self.cursor;
        let max_len = prev_snap.len().max(new_snap.len());

        let regions = if new_snap.len() <= SYNC_WATCH_DELTA_BYTES {
            let parsed_new = parse_document_for_path(
                &new_snap,
                Some(&path),
                self.explicit_format,
                self.explicit_schema.as_deref(),
                &self.schema_registry,
            );
            collect_watch_regions(&parsed_new)
        } else {
            collect_watch_regions(&self.parsed)
        };

        self.cancel_non_save_ops();
        if self.diff.as_ref().is_some_and(|d| d.is_unsaved_diff) {
            self.close_diff_session();
        }
        self.doc = new_doc;
        self.cursor = saved_cursor.min(self.doc.len().saturating_sub(1));
        self.selection = None;
        self.selection_anchor = None;
        self.nibble_low = false;
        self.top_row = self.top_row.min(self.max_top_row());
        self.external_change_detected = false;
        self.integrity_checklist = None;
        self.inspector_edit = None;
        self.node_edit = None;
        self.crc_result = None;
        self.find_results = None;
        self.extracted_strings = None;
        self.results_filter.clear();
        self.results_open = false;
        self.results_filter_focused = false;
        self.watch_reload_count = self.watch_reload_count.saturating_add(1);
        self.watch_prev_doc = Some(prev_doc);
        let reload_seq = self.watch_reload_count;

        let max_watch_delta = self.config.memory_profile.max_watch_delta_bytes();
        if max_len <= SYNC_WATCH_DELTA_BYTES || max_len > max_watch_delta {
            let summary =
                compute_watch_delta(reload_seq, &prev_snap, &new_snap, &regions, max_watch_delta);
            self.status_message = format_watch_delta_status(&summary);
            self.watch_delta = Some(summary);
            self.recompute_grid_layout();
            self.refresh_grid();
            return self.after_doc_edit_tasks();
        }

        self.watch_delta_gen = self.watch_delta_gen.saturating_add(1);
        let generation = self.watch_delta_gen;
        let placeholder = WatchDeltaSummary {
            reload_seq,
            old_len: prev_snap.len(),
            new_len: new_snap.len(),
            max_delta_bytes: max_watch_delta,
            changed_bytes: None,
            hunk_count: 0,
            first_change_offset: None,
            first_change_len: 0,
            top_regions: Vec::new(),
            computing: true,
        };
        self.status_message = format!(
            "Reloaded #{} ({}) — computing build delta...",
            reload_seq,
            fmt_bytes_human(new_snap.len())
        );
        self.watch_delta = Some(placeholder);
        self.recompute_grid_layout();
        self.refresh_grid();
        let edit_task = self.after_doc_edit_tasks();
        let delta_task = Task::perform(
            async move {
                compute_watch_delta(reload_seq, &prev_snap, &new_snap, &regions, max_watch_delta)
            },
            move |summary| Message::WatchDeltaCompleted {
                generation,
                summary,
            },
        );
        Task::batch([edit_task, delta_task])
    }

    fn first_dirty_tab_index(&self) -> Option<usize> {
        if self.doc.is_dirty() {
            return Some(self.active_tab_index());
        }
        for (i, tab) in self.tabs_before.iter().enumerate() {
            if tab.doc.is_dirty() {
                return Some(i);
            }
        }
        let base = self.tabs_before.len() + 1;
        for (j, tab) in self.tabs_after.iter().enumerate() {
            if tab.doc.is_dirty() {
                return Some(base + j);
            }
        }
        None
    }

    fn cancel_non_save_ops(&mut self) {
        // A save still in progress is cancelled too, and its result then ignored, since the
        // callers replace or revert the active document; where they can, they refuse to run
        // while a save is in progress instead.
        self.save_in_flight = None;
        if let Some(cancel) = self.active_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
            // A tab that is left keeps this message; it said that the operation is running.
            self.status_message = "Operation cancelled".to_owned();
        }
        if let Some(cancel) = self.stats_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        if let Some(cancel) = self.minimap_cancel.take() {
            cancel.store(true, Ordering::Relaxed);
        }
        if let Some(diff) = &mut self.diff
            && let Some(cancel) = diff.diff_cancel.take()
        {
            cancel.store(true, Ordering::Relaxed);
            diff.diff_gen = diff.diff_gen.saturating_add(1);
        }
        self.op_gen = self.op_gen.saturating_add(1);
        self.parse_gen = self.parse_gen.saturating_add(1);
        self.stats_gen = self.stats_gen.saturating_add(1);
        self.minimap_gen = self.minimap_gen.saturating_add(1);
        self.watch_delta_gen = self.watch_delta_gen.saturating_add(1);
        self.active_progress = None;
    }

    fn swap_active_tab_with(&mut self, incoming: TabSnapshot) -> TabSnapshot {
        TabSnapshot {
            doc: std::mem::replace(&mut self.doc, incoming.doc),
            tab_title: std::mem::replace(&mut self.tab_title, incoming.tab_title),
            parsed: std::mem::replace(&mut self.parsed, incoming.parsed),
            needs_parse: std::mem::replace(&mut self.parse_pending, incoming.needs_parse),
            needs_minimap: std::mem::replace(&mut self.minimap_pending, incoming.needs_minimap),
            spans: std::mem::replace(&mut self.spans, incoming.spans),
            expanded_nodes: std::mem::replace(&mut self.expanded_nodes, incoming.expanded_nodes),
            explicit_schema: std::mem::replace(&mut self.explicit_schema, incoming.explicit_schema),
            explicit_schema_path: std::mem::replace(
                &mut self.explicit_schema_path,
                incoming.explicit_schema_path,
            ),
            explicit_format: std::mem::replace(&mut self.explicit_format, incoming.explicit_format),
            hovered_point: std::mem::replace(&mut self.hovered_point, incoming.hovered_point),
            hovered_offset: std::mem::replace(&mut self.hovered_offset, incoming.hovered_offset),
            diff: std::mem::replace(&mut self.diff, incoming.diff),
            split: std::mem::replace(&mut self.split, incoming.split),
            top_row: std::mem::replace(&mut self.top_row, incoming.top_row),
            cursor: std::mem::replace(&mut self.cursor, incoming.cursor),
            selection_anchor: std::mem::replace(
                &mut self.selection_anchor,
                incoming.selection_anchor,
            ),
            selection: std::mem::replace(&mut self.selection, incoming.selection),
            active_pane: std::mem::replace(&mut self.active_pane, incoming.active_pane),
            nibble_low: std::mem::replace(&mut self.nibble_low, incoming.nibble_low),
            edit_mode: std::mem::replace(&mut self.edit_mode, incoming.edit_mode),
            inspector_edit: std::mem::replace(&mut self.inspector_edit, incoming.inspector_edit),
            node_edit: std::mem::replace(&mut self.node_edit, incoming.node_edit),
            base_address: std::mem::replace(&mut self.base_address, incoming.base_address),
            minimap_buckets: std::mem::replace(&mut self.minimap_buckets, incoming.minimap_buckets),
            selection_stats: std::mem::replace(&mut self.selection_stats, incoming.selection_stats),
            file_stats_requested: std::mem::replace(
                &mut self.file_stats_requested,
                incoming.file_stats_requested,
            ),
            stats_notice: std::mem::replace(&mut self.stats_notice, incoming.stats_notice),
            external_change_detected: std::mem::replace(
                &mut self.external_change_detected,
                incoming.external_change_detected,
            ),
            watch_mode: std::mem::replace(&mut self.watch_mode, incoming.watch_mode),
            watch_reload_count: std::mem::replace(
                &mut self.watch_reload_count,
                incoming.watch_reload_count,
            ),
            watch_delta: std::mem::replace(&mut self.watch_delta, incoming.watch_delta),
            watch_prev_doc: std::mem::replace(&mut self.watch_prev_doc, incoming.watch_prev_doc),
            bookmarks: std::mem::replace(&mut self.bookmarks, incoming.bookmarks),
            bookmark_input: std::mem::replace(&mut self.bookmark_input, incoming.bookmark_input),
            bookmark_color: std::mem::replace(&mut self.bookmark_color, incoming.bookmark_color),
            find_results: std::mem::replace(&mut self.find_results, incoming.find_results),
            extracted_strings: std::mem::replace(
                &mut self.extracted_strings,
                incoming.extracted_strings,
            ),
            results_tab: std::mem::replace(&mut self.results_tab, incoming.results_tab),
            results_filter: std::mem::replace(&mut self.results_filter, incoming.results_filter),
            results_open: std::mem::replace(&mut self.results_open, incoming.results_open),
            nav_back: std::mem::replace(&mut self.nav_back, incoming.nav_back),
            nav_forward: std::mem::replace(&mut self.nav_forward, incoming.nav_forward),
            status_message: std::mem::replace(&mut self.status_message, incoming.status_message),
        }
    }

    fn switch_to_tab(&mut self, target: usize) -> Task<Message> {
        if target >= self.tab_count() || target == self.active_tab_index() {
            return Task::none();
        }
        if self.save_in_progress() {
            self.status_message = "Wait for active save to finish before switching tabs".to_owned();
            return Task::none();
        }

        self.close_all_modals();
        self.cancel_non_save_ops();
        self.pending_confirm = None;
        self.after_save_action = None;

        let active = self.active_tab_index();
        let (needs_parse, needs_minimap) = if target < active {
            let mut moved = self.tabs_before.drain(target..).collect::<Vec<_>>();
            let target_tab = moved.remove(0);
            let np = target_tab.needs_parse;
            let nm = target_tab.needs_minimap;
            let outgoing = self.swap_active_tab_with(target_tab);
            moved.push(outgoing);
            moved.append(&mut self.tabs_after);
            self.tabs_after = moved;
            (np, nm)
        } else {
            let rel = target - active - 1;
            let mut prefix = self.tabs_after.drain(..=rel).collect::<Vec<_>>();
            let target_tab = prefix.pop().expect("valid tab index");
            let np = target_tab.needs_parse;
            let nm = target_tab.needs_minimap;
            let outgoing = self.swap_active_tab_with(target_tab);
            self.tabs_before.push(outgoing);
            self.tabs_before.extend(prefix);
            (np, nm)
        };

        if self.probe_external_change() && !self.watch_mode {
            self.external_change_detected = true;
        }
        if !self.grid_config.show_text_column && self.active_pane == ActivePane::Ascii {
            self.active_pane = ActivePane::Hex;
        }
        self.grid_config.base_address = self.base_address;
        self.base_address_input = format!("0x{:X}", self.base_address);
        self.crc_result = None;
        self.results_filter_focused = false;
        self.histogram_hover = None;
        self.top_row = self.top_row.min(self.max_top_row());
        self.recompute_grid_layout();
        self.refresh_grid();
        self.refresh_right_grid();

        let stats_task = self.refresh_selection_stats();
        let mut tasks = vec![stats_task];
        if self.watch_mode {
            tasks.push(self.poll_watched_file());
        }
        if needs_parse {
            tasks.push(self.spawn_parse_task());
        }
        if needs_minimap || (self.minimap_buckets.is_empty() && !self.doc.is_empty()) {
            tasks.push(self.spawn_minimap_task());
        }
        if self.diff.as_ref().is_some_and(|d| d.result.is_none()) {
            tasks.push(self.spawn_diff_task());
        }
        self.persist_last_session();
        Task::batch(tasks)
    }

    fn next_tab(&mut self) -> Task<Message> {
        let total = self.tab_count();
        if total <= 1 {
            return Task::none();
        }
        let next = (self.active_tab_index() + 1) % total;
        self.switch_to_tab(next)
    }

    fn prev_tab(&mut self) -> Task<Message> {
        let total = self.tab_count();
        if total <= 1 {
            return Task::none();
        }
        let active = self.active_tab_index();
        let prev = if active == 0 { total - 1 } else { active - 1 };
        self.switch_to_tab(prev)
    }

    /// Called once `path` is open in the active tab, with the bookmarks stored for it: the entry
    /// kept for that file by the workspace last loaded, which did not open it, is forgotten, so
    /// that a save over that workspace lists the file once, for its tab, and not at all once the
    /// tab is closed. So that such a save keeps what the entry held, the tab takes on its
    /// bookmarks, unless bookmarks are stored for the file (as when the workspace opens a tab),
    /// and its position.
    fn adopt_unopened_workspace_tab(&mut self, path: &Path) {
        let Some(unopened) = &mut self.unopened_workspace_tabs else {
            return;
        };
        let forgotten = unopened.forget_open(&OpenFiles::new([path]));
        let Some(entry) = forgotten.into_iter().next() else {
            return;
        };
        if self.bookmarks.is_empty() {
            self.bookmarks = entry.bookmarks;
        }
        self.cursor = match self.doc.len() {
            0 => 0,
            len => entry.cursor.min(len - 1),
        };
        self.top_row = entry.top_row.min(self.max_top_row());
    }

    fn open_path_in_new_tab(&mut self, path: PathBuf, read_only: bool) -> Task<Message> {
        if self.save_in_progress() {
            self.status_message = "Wait for active save to finish before opening tab".to_owned();
            return Task::none();
        }
        let doc = match self.open_doc_with_budget(&path, read_only) {
            Ok(d) => d,
            Err(err) => {
                self.status_message = format!("Open tab failed: {err}");
                return Task::none();
            }
        };

        self.close_all_modals();
        self.cancel_non_save_ops();
        self.pending_confirm = None;
        self.after_save_action = None;

        self.config.record_recent(&path);
        self.save_config();

        let msg = format!("Opened {} ({} bytes)", path.display(), doc.len());
        let mut fresh = TabSnapshot::new_empty(doc, None, msg);
        fresh.edit_mode = self.config.default_edit_mode.into();
        let prev_active = self.swap_active_tab_with(fresh);
        self.tabs_before.push(prev_active);
        if let Some(dir) = self.config_dir.as_deref() {
            let loaded = load_file_bookmarks(dir, &path);
            self.bookmarks = loaded.value;
            append_status_note(&mut self.status_message, loaded.warning.as_deref());
        }

        self.grid_config.base_address = self.base_address;
        self.base_address_input = format!("0x{:X}", self.base_address);
        self.crc_result = None;
        self.results_filter_focused = false;
        self.recompute_grid_layout();
        self.adopt_unopened_workspace_tab(&path);
        self.refresh_grid();
        self.persist_last_session();
        let stats_task = self.refresh_selection_stats();
        Task::batch([
            self.spawn_parse_task(),
            self.spawn_minimap_task(),
            stats_task,
        ])
    }

    fn create_new_file_tab(&mut self) -> Task<Message> {
        if self.save_in_progress() {
            self.status_message = "Wait for active save to finish before creating tab".to_owned();
            return Task::none();
        }

        self.close_all_modals();
        self.cancel_non_save_ops();
        self.pending_confirm = None;
        self.after_save_action = None;

        self.untitled_counter = self.untitled_counter.saturating_add(1);
        let title = format!("Untitled {}", self.untitled_counter);
        let mut doc = Document::empty();
        doc.set_page_cache_bytes(self.config.memory_profile.page_cache_bytes());
        doc.set_max_undo_steps(self.config.memory_profile.max_undo_steps());
        let mut fresh = TabSnapshot::new_empty(
            doc,
            None,
            format!(
                "Created {title} (Insert mode — type hex/ASCII, paste, or Shift+T to insert bytes)"
            ),
        );
        fresh.edit_mode = EditMode::Insert;
        fresh.tab_title = Some(title);

        let prev_active = self.swap_active_tab_with(fresh);
        self.tabs_before.push(prev_active);
        self.bookmarks.clear();

        self.grid_config.base_address = self.base_address;
        self.base_address_input = format!("0x{:X}", self.base_address);
        self.crc_result = None;
        self.results_filter_focused = false;
        self.recompute_grid_layout();
        self.refresh_grid();
        self.refresh_selection_stats()
    }

    fn open_slice_in_new_tab(
        &mut self,
        offset: u64,
        length: u64,
        label: Option<String>,
    ) -> Task<Message> {
        if self.save_in_progress() {
            self.status_message = "Wait for active save to finish before creating tab".to_owned();
            return Task::none();
        }
        let doc_len = self.doc.len();
        let actual_len = length.min(doc_len.saturating_sub(offset));
        if offset >= doc_len || actual_len == 0 {
            self.status_message = "Cannot open empty byte range in new tab".to_owned();
            return Task::none();
        }
        let mut slice_doc = match self.doc.slice_document(offset, actual_len, false) {
            Ok(d) => d,
            Err(err) => {
                self.status_message = format!("Open slice failed: {err}");
                return Task::none();
            }
        };
        slice_doc.set_max_undo_steps(self.config.memory_profile.max_undo_steps());

        self.close_all_modals();
        self.cancel_non_save_ops();
        self.pending_confirm = None;
        self.after_save_action = None;

        let parent = tab_label(&self.doc, self.tab_title.as_deref());
        let title = match label {
            Some(name) => format!(
                "{} :: {}",
                truncate_chars(&parent, 18),
                truncate_chars(&name, 20)
            ),
            None => format!(
                "{} [0x{:X}..+{}B]",
                truncate_chars(&parent, 16),
                offset,
                actual_len
            ),
        };
        let msg = format!("Opened virtual slice {title} ({actual_len} B from 0x{offset:X})");
        let mut fresh = TabSnapshot::new_empty(slice_doc, None, msg);
        fresh.edit_mode = self.config.default_edit_mode.into();
        fresh.tab_title = Some(title);

        let prev_active = self.swap_active_tab_with(fresh);
        self.tabs_before.push(prev_active);
        self.bookmarks.clear();

        self.base_address = 0;
        self.grid_config.base_address = 0;
        self.base_address_input = "0x0".to_owned();
        self.crc_result = None;
        self.results_filter_focused = false;
        self.recompute_grid_layout();
        self.refresh_grid();
        let stats_task = self.refresh_selection_stats();
        Task::batch([
            self.spawn_parse_task(),
            self.spawn_minimap_task(),
            stats_task,
        ])
    }

    fn close_tab_now(&mut self, index: usize) -> Task<Message> {
        if self.tab_count() <= 1 {
            self.status_message = "Cannot close the last remaining tab".to_owned();
            return Task::none();
        }
        let active = self.active_tab_index();
        if index < active {
            self.tabs_before.remove(index);
            self.recompute_grid_layout();
            self.persist_last_session();
            return Task::none();
        }
        if index > active {
            self.tabs_after.remove(index - active - 1);
            self.recompute_grid_layout();
            self.persist_last_session();
            return Task::none();
        }

        self.close_all_modals();
        self.cancel_non_save_ops();
        self.pending_confirm = None;
        self.after_save_action = None;

        let replacement = if !self.tabs_after.is_empty() {
            self.tabs_after.remove(0)
        } else {
            self.tabs_before.pop().expect("tab_count > 1")
        };
        let needs_parse = replacement.needs_parse;
        let needs_minimap = replacement.needs_minimap;
        let closed = self.swap_active_tab_with(replacement);
        if let Some(mut diff) = closed.diff
            && let Some(flag) = diff.diff_cancel.take()
        {
            flag.store(true, Ordering::Relaxed);
        }

        if self.probe_external_change() && !self.watch_mode {
            self.external_change_detected = true;
        }
        if !self.grid_config.show_text_column && self.active_pane == ActivePane::Ascii {
            self.active_pane = ActivePane::Hex;
        }
        self.grid_config.base_address = self.base_address;
        self.base_address_input = format!("0x{:X}", self.base_address);
        self.crc_result = None;
        self.results_filter_focused = false;
        self.histogram_hover = None;
        self.top_row = self.top_row.min(self.max_top_row());
        self.recompute_grid_layout();
        self.refresh_grid();
        self.refresh_right_grid();

        let stats_task = self.refresh_selection_stats();
        let mut tasks = vec![stats_task];
        if self.watch_mode {
            tasks.push(self.poll_watched_file());
        }
        if needs_parse {
            tasks.push(self.spawn_parse_task());
        }
        if needs_minimap || (self.minimap_buckets.is_empty() && !self.doc.is_empty()) {
            tasks.push(self.spawn_minimap_task());
        }
        if self.diff.as_ref().is_some_and(|d| d.result.is_none()) {
            tasks.push(self.spawn_diff_task());
        }
        self.persist_last_session();
        Task::batch(tasks)
    }

    fn total_rows(&self) -> u64 {
        self.doc
            .len()
            .max(1)
            .div_ceil(self.grid_config.bytes_per_row as u64)
    }

    fn max_top_row(&self) -> u64 {
        self.total_rows()
            .saturating_sub(self.grid_config.visible_rows as u64)
    }

    fn selected_or_cursor_bytes(&self, max_len: usize) -> Vec<u8> {
        let (start, len) = match self.selection {
            Some((a, b)) => {
                let (s, e) = if a <= b { (a, b) } else { (b, a) };
                (s, (e - s + 1).min(max_len as u64) as usize)
            }
            None => (self.cursor, 1),
        };
        self.doc.read_vec(start, len).unwrap_or_default()
    }

    fn refresh_grid(&mut self) {
        let state = HexGridState {
            top_row: self.top_row,
            cursor: self.cursor,
            selection: self.selection,
            active_pane: self.active_pane,
            nibble_low: self.nibble_low,
            edit_mode: self.edit_mode,
        };
        let empty_diff = [];
        let diff_spans = self
            .diff
            .as_ref()
            .map(|d| d.left_diff_spans.as_slice())
            .unwrap_or(&empty_diff);
        let bpr = self.grid_config.bytes_per_row as u64;
        let win_start = self.top_row.saturating_mul(bpr);
        let win_end = win_start.saturating_add((self.grid_config.visible_rows as u64) * bpr);
        let dirty_ranges = self.doc.dirty_ranges_in(win_start, win_end);
        let bookmark_overlays: Vec<BookmarkOverlay> = self
            .bookmarks
            .iter()
            .map(|b| BookmarkOverlay {
                start: b.offset,
                end_inclusive: b.offset.saturating_add(b.length.saturating_sub(1)),
                color: b.color,
            })
            .collect();
        self.rendered_grid = self.renderer.render_with_overlays(
            &self.doc,
            &self.spans,
            GridOverlays {
                diff_spans,
                dirty_ranges: &dirty_ranges,
                bookmarks: &bookmark_overlays,
                palette: GridPalette::for_mode(self.theme_mode),
            },
            &self.grid_config,
            &state,
        );
        self.refresh_split_grid();
    }

    fn init_split_pane(&mut self) {
        let mut renderer = HexGridRenderer::new();
        let state = HexGridState {
            top_row: self.top_row,
            cursor: self.cursor,
            selection: self.selection,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
        };
        let rendered_grid = renderer.render_with_overlays(
            &self.doc,
            &self.spans,
            GridOverlays {
                palette: GridPalette::for_mode(self.theme_mode),
                ..Default::default()
            },
            &self.grid_config,
            &state,
        );
        self.split = Some(SplitPane {
            renderer,
            rendered_grid,
            top_row: self.top_row,
            cursor: self.cursor,
            selection: self.selection,
            selection_anchor: self.selection_anchor,
            hovered_point: None,
            hovered_offset: None,
        });
        self.refresh_split_grid();
    }

    fn refresh_split_grid(&mut self) {
        let doc_len = self.doc.len();
        let max_top = self.max_top_row();
        let bpr = self.grid_config.bytes_per_row as u64;
        let visible_rows = self.grid_config.visible_rows as u64;
        let bookmark_overlays: Vec<BookmarkOverlay> = self
            .bookmarks
            .iter()
            .map(|b| BookmarkOverlay {
                start: b.offset,
                end_inclusive: b.offset.saturating_add(b.length.saturating_sub(1)),
                color: b.color,
            })
            .collect();

        let Some(split) = &mut self.split else {
            return;
        };
        split.top_row = split.top_row.min(max_top);
        if doc_len == 0 {
            split.cursor = 0;
            split.selection = None;
            split.selection_anchor = None;
        } else {
            let max_off = doc_len - 1;
            split.cursor = split.cursor.min(max_off);
            split.selection_anchor = split.selection_anchor.map(|a| a.min(max_off));
            split.selection = split.selection.and_then(|(a, b)| {
                let lo = a.min(b);
                let hi = a.max(b);
                if lo > max_off {
                    None
                } else {
                    Some((lo, hi.min(max_off)))
                }
            });
        }
        let win_start = split.top_row.saturating_mul(bpr);
        let win_end = win_start.saturating_add(visible_rows * bpr);
        let dirty_ranges = self.doc.dirty_ranges_in(win_start, win_end);
        let state = HexGridState {
            top_row: split.top_row,
            cursor: split.cursor,
            selection: split.selection,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
        };
        split.rendered_grid = split.renderer.render_with_overlays(
            &self.doc,
            &self.spans,
            GridOverlays {
                dirty_ranges: &dirty_ranges,
                bookmarks: &bookmark_overlays,
                palette: GridPalette::for_mode(self.theme_mode),
                ..Default::default()
            },
            &self.grid_config,
            &state,
        );
    }

    fn persist_active_bookmarks(&self) {
        if let (Some(dir), Some(path)) = (self.config_dir.as_deref(), self.doc.path()) {
            let _ = save_file_bookmarks(dir, path, &self.bookmarks);
        }
    }

    fn build_workspace_file(&self) -> WorkspaceFile {
        let active_idx = self.active_tab_index();
        let mut tabs = Vec::new();
        let mut mapped_active = 0usize;
        let mut saw_active = false;

        let mut push_tab = |is_active: bool,
                            path: Option<&Path>,
                            read_only: bool,
                            cursor: u64,
                            top_row: u64,
                            base_address: u64,
                            explicit_format: Option<FormatKind>,
                            schema_path: Option<&PathBuf>,
                            diff_path: Option<PathBuf>,
                            bookmarks: &[Bookmark]| {
            let Some(p) = path else {
                return;
            };
            if is_active {
                mapped_active = tabs.len();
                saw_active = true;
            }
            // Absolute, because relative entries resolve against the workspace file's directory
            // when loaded, while a document opened by a relative path is relative to the cwd.
            tabs.push(WorkspaceTab {
                path: absolute_path(p),
                read_only,
                cursor,
                top_row,
                base_address,
                format: explicit_format.map(|f| f.cli_name().to_owned()),
                schema_path: schema_path.map(|sp| absolute_path(sp)),
                diff_path: diff_path.map(|dp| absolute_path(&dp)),
                bookmarks: bookmarks.to_vec(),
            });
        };

        for (i, t) in self.tabs_before.iter().enumerate() {
            push_tab(
                i == active_idx,
                t.doc.path(),
                t.doc.read_only(),
                t.cursor,
                t.top_row,
                t.base_address,
                t.explicit_format,
                t.explicit_schema_path.as_ref(),
                t.diff
                    .as_ref()
                    .filter(|d| !d.is_unsaved_diff)
                    .and_then(|d| d.right_doc.path())
                    .map(Path::to_path_buf),
                &t.bookmarks,
            );
        }
        push_tab(
            true,
            self.doc.path(),
            self.doc.read_only(),
            self.cursor,
            self.top_row,
            self.base_address,
            self.explicit_format,
            self.explicit_schema_path.as_ref(),
            self.diff
                .as_ref()
                .filter(|d| !d.is_unsaved_diff)
                .and_then(|d| d.right_doc.path())
                .map(Path::to_path_buf),
            &self.bookmarks,
        );
        for t in &self.tabs_after {
            push_tab(
                false,
                t.doc.path(),
                t.doc.read_only(),
                t.cursor,
                t.top_row,
                t.base_address,
                t.explicit_format,
                t.explicit_schema_path.as_ref(),
                t.diff
                    .as_ref()
                    .filter(|d| !d.is_unsaved_diff)
                    .and_then(|d| d.right_doc.path())
                    .map(Path::to_path_buf),
                &t.bookmarks,
            );
        }
        WorkspaceFile {
            version: 1,
            active_tab: if saw_active { mapped_active } else { 0 },
            tabs,
        }
    }

    /// How [`Self::load_workspace_now`] reads the entries of the workspace file at `path`.
    fn workspace_entries<'a>(&self, path: &'a Path) -> WorkspaceEntries<'a> {
        // Nybble's own last-session file restores every tab of the previous session, and keeps
        // resolving relative entries against the cwd, which is how older versions wrote them (they
        // are written as absolute paths now).
        let is_session_file = self
            .config_dir
            .as_deref()
            .is_some_and(|dir| last_session_path(dir) == path);
        WorkspaceEntries {
            is_session_file,
            tab_limit: if is_session_file {
                usize::MAX
            } else {
                MAX_WORKSPACE_TABS
            },
            base_dir: (!is_session_file).then(|| path.parent().unwrap_or(Path::new(""))),
        }
    }

    /// For the status bar after a save over the workspace file at `path`: how many of the tabs it
    /// lists are not among the files `open`, and so are dropped, naming the first of them, or, when
    /// none of those checked is dropped but some were not checked, how many of them may be. `None`
    /// when there are none, or no such file can be loaded.
    fn tabs_not_open_note(&self, path: &Path, open: &OpenFiles) -> Option<String> {
        ensure_workspace_file(path).ok()?;
        let ws = WorkspaceFile::load_from_path(path).ok()?;
        let entries = self.workspace_entries(path);
        // Every tab is counted. Telling whether one is open resolves it on disk only when it has
        // the name of an open file (see [`OpenFiles`]: a listed path can reach a network share),
        // and at most this many are resolved: tabs beyond that are left out, and the count is
        // then a lower bound.
        let mut lookups = MAX_WORKSPACE_TABS + MAX_UNOPENED_WORKSPACE_TABS;
        let mut unchecked = 0usize;
        let mut count = 0usize;
        let mut first = None;
        for tab in &ws.tabs {
            let tab_path = entries.resolve(&tab.path);
            if open.may_contain(&tab_path) {
                if lookups == 0 {
                    unchecked += 1;
                    continue;
                }
                lookups -= 1;
                if open.contains(&tab_path) {
                    continue;
                }
            }
            count += 1;
            first.get_or_insert(tab_path);
        }
        let Some(first) = first else {
            return (unchecked > 0).then(|| {
                format!(
                    " (may have dropped tab(s) it listed: {unchecked} with the name of an open \
                     file were not checked)"
                )
            });
        };
        let first = truncate_chars_from_left(&absolute_path(&first).display().to_string(), 96);
        let count = if unchecked > 0 {
            format!("at least {count}")
        } else {
            format!("the {count}")
        };
        Some(format!(
            " (dropped {count} tab(s) it listed that are not open, first: {first})"
        ))
    }

    /// Fails, with the status message to show, for a workspace that [`Self::load_workspace_now`]
    /// would refuse (see [`Self::read_workspace`]). Checked before asking to save changes, and
    /// again before any tab is closed, so that a workspace that cannot be loaded costs no edits.
    fn check_workspace_loadable(&self, path: &Path) -> Result<(), String> {
        self.read_workspace(path).map(drop)
    }

    /// Reads the workspace file at `path` and opens the files of the tabs it opens, as
    /// [`Self::load_workspace_now`] loads it, changing nothing. Fails, with the status message to
    /// show, for a file [`ensure_workspace_file`] refuses, one that does not parse, one none of
    /// whose tabs it would open can be read, and one Nybble could not save again: what a save of
    /// it writes, which has absolute paths and may escape characters at more length than the file
    /// does, must not be larger than [`MAX_WORKSPACE_FILE_BYTES`].
    fn read_workspace(&self, path: &Path) -> Result<WorkspaceRead, String> {
        ensure_workspace_file(path)?;
        let mut ws = WorkspaceFile::load_from_path(path)?;
        let entries = self.workspace_entries(path);
        let mut unopened = ws.tabs.split_off(entries.tab_limit.min(ws.tabs.len()));
        let unopened_count = unopened.len();
        unopened.truncate(MAX_UNOPENED_WORKSPACE_TABS);
        let resolve = |entry: &Path| entries.resolve(entry);
        // Kept with absolute paths, so that they still name the same files after a save.
        for tab in &mut unopened {
            tab.path = absolute_path(&resolve(&tab.path));
            tab.schema_path = tab
                .schema_path
                .as_deref()
                .map(|p| absolute_path(&resolve(p)));
            tab.diff_path = tab.diff_path.as_deref().map(|p| absolute_path(&resolve(p)));
        }
        let force_read_only = self.launch_read_only || self.config.default_read_only;

        let mut tabs: Vec<WorkspaceReadTab> = Vec::new();
        let mut active = 0usize;
        let mut skipped = 0usize;
        let mut first_skip: Option<String> = None;
        let mut writable = 0usize;
        let mut first_writable: Option<(String, bool)> = None;
        let workspace_dir = file_identity(
            path.parent()
                .filter(|dir| !dir.as_os_str().is_empty())
                .unwrap_or(Path::new(".")),
        );
        let mut bookmark_warning: Option<String> = None;
        let mut bookmark_budget = WorkspaceBookmarkBudget::default();

        for (orig_idx, mut entry) in ws.tabs.into_iter().enumerate() {
            entry.path = resolve(&entry.path);
            let read_only = entry.read_only || force_read_only;
            let doc = match self.open_doc_with_budget(&entry.path, read_only) {
                Ok(doc) => doc,
                Err(err) => {
                    skipped += 1;
                    first_skip.get_or_insert_with(|| skipped_tab_note(&entry.path, &err));
                    continue;
                }
            };
            if !doc.read_only() {
                writable += 1;
                // Named as the file it really is: `..`, `.` and symlinks can make an entry seem to
                // stay in the workspace's folder, and a long path keeps its file name in view.
                let real =
                    std::fs::canonicalize(&entry.path).unwrap_or_else(|_| entry.path.clone());
                let outside = !real.starts_with(&workspace_dir);
                if first_writable
                    .as_ref()
                    .is_none_or(|&(_, named_outside)| outside && !named_outside)
                {
                    let shown = truncate_chars_from_left(&real.display().to_string(), 96);
                    first_writable = Some((shown, outside));
                }
            }
            if orig_idx == ws.active_tab {
                active = tabs.len();
            }
            entry.schema_path = entry.schema_path.as_deref().map(resolve);
            entry.diff_path = entry.diff_path.as_deref().map(resolve);
            entry.cursor = match doc.len() {
                0 => 0,
                len => entry.cursor.min(len - 1),
            };

            // Bookmarks stored for this file win. Otherwise the workspace's own bookmarks show in
            // this tab only; like any tab's bookmarks, they reach the bookmark store only when the
            // user edits them or saves the file.
            let stored = match self.config_dir.as_deref() {
                Some(dir) => {
                    let stored = load_file_bookmarks(dir, &entry.path);
                    if bookmark_warning.is_none() {
                        bookmark_warning = stored.warning;
                    }
                    stored.value
                }
                None => Vec::new(),
            };
            if stored.is_empty() {
                bookmark_budget.take(&mut entry.bookmarks);
            } else {
                entry.bookmarks = Vec::new();
            }
            tabs.push(WorkspaceReadTab { entry, doc, stored });
        }

        // Kept for a save, after those of the tabs it opens.
        for tab in &mut unopened {
            bookmark_budget.take(&mut tab.bookmarks);
        }

        let mut notes = Vec::new();
        if let Some(reason) = &first_skip {
            notes.push(format!("{skipped} skipped, first: {reason}"));
        }
        if unopened_count > 0 {
            let mut note = format!(
                "{unopened_count} more not opened: a workspace opens at most {MAX_WORKSPACE_TABS} tabs"
            );
            if unopened_count > unopened.len() {
                note.push_str(&format!(
                    ", and saving over it keeps {MAX_UNOPENED_WORKSPACE_TABS} of them"
                ));
            }
            notes.push(note);
        }
        notes.extend(bookmark_budget.note());

        if tabs.is_empty() {
            if notes.is_empty() {
                notes.push("it lists no tabs".to_owned());
            }
            return Err(format!(
                "Workspace {} has no readable files ({})",
                path.display(),
                notes.join("; ")
            ));
        }

        // Nybble never writes a workspace it cannot read back, so it would not save this one
        // again: not even over itself, which also writes the entries it does not open.
        let as_saved = WorkspaceFile {
            version: 1,
            active_tab: active,
            tabs: tabs
                .iter()
                .map(WorkspaceReadTab::as_saved)
                .chain(unopened.iter().cloned())
                .collect(),
        };
        if let Err(err @ WorkspaceSaveError::TooLarge { .. }) = as_saved.to_text() {
            return Err(format!(
                "Workspace {} not opened: as Nybble would save it, {err}",
                path.display()
            ));
        }

        Ok(WorkspaceRead {
            tabs,
            active,
            unopened,
            unopened_count,
            is_session_file: entries.is_session_file,
            notes,
            writable,
            first_writable,
            bookmark_warning,
        })
    }

    /// Replaces the open tabs with those listed in the workspace file at `path`. A workspace may
    /// come from someone else, so it opens only regular files, resolves relative entries against
    /// its own directory, honours `--read-only` and the user's read-only default, reports the tabs
    /// it opened writable, does not write its bookmarks to the bookmark store, and opens at most
    /// [`MAX_WORKSPACE_TABS`] tabs unless it is Nybble's own last-session file (the others are
    /// kept for a save to the same file). Nothing changes when it is refused (see
    /// [`Self::read_workspace`]).
    fn load_workspace_now(&mut self, path: &Path) -> (bool, Task<Message>) {
        let WorkspaceRead {
            tabs,
            active: target_active,
            unopened,
            unopened_count,
            is_session_file,
            notes: mut load_notes,
            writable,
            first_writable,
            bookmark_warning,
        } = match self.read_workspace(path) {
            Ok(read) => read,
            Err(err) => {
                self.status_message = err;
                return (false, Task::none());
            }
        };

        let mut snapshots: Vec<TabSnapshot> = Vec::with_capacity(tabs.len());
        let mut diff_paths: Vec<Option<PathBuf>> = Vec::with_capacity(tabs.len());
        let mut loaded_paths: Vec<PathBuf> = Vec::with_capacity(tabs.len());
        for WorkspaceReadTab { entry, doc, stored } in tabs {
            let explicit_format = entry.format.as_deref().and_then(FormatKind::from_cli_name);
            let msg = format!("Opened {} ({} bytes)", entry.path.display(), doc.len());
            let mut snap = TabSnapshot::new_empty(doc, explicit_format, msg);
            snap.edit_mode = self.config.default_edit_mode.into();
            if let Some(sp) = entry.schema_path
                && ensure_regular_file(&sp).is_ok()
                && let Ok(spec) = self.schema_registry.load_file(&sp)
            {
                snap.explicit_schema = Some(spec);
                snap.explicit_schema_path = Some(sp);
            }
            snap.base_address = entry.base_address;
            snap.cursor = entry.cursor;
            snap.top_row = entry.top_row;
            snap.bookmarks = if stored.is_empty() {
                entry.bookmarks
            } else {
                stored
            };
            diff_paths.push(entry.diff_path);
            loaded_paths.push(entry.path);
            snapshots.push(snap);
        }

        self.close_all_modals();
        self.cancel_non_save_ops();
        self.pending_confirm = None;
        self.after_save_action = None;
        self.unopened_workspace_tabs = (unopened_count > 0).then(|| UnopenedWorkspaceTabs {
            source: file_identity(path),
            dropped: unopened_count - unopened.len(),
            tabs: unopened,
        });
        for p in &loaded_paths {
            self.config.record_recent(p);
        }
        self.save_config();

        for mut old in self.tabs_before.drain(..).chain(self.tabs_after.drain(..)) {
            if let Some(mut d) = old.diff.take()
                && let Some(flag) = d.diff_cancel.take()
            {
                flag.store(true, Ordering::Relaxed);
            }
        }
        if let Some(mut old_diff) = self.diff.take()
            && let Some(flag) = old_diff.diff_cancel.take()
        {
            flag.store(true, Ordering::Relaxed);
        }

        let target_diff_path = diff_paths.get(target_active).and_then(Clone::clone);
        let after_snaps = snapshots.split_off(target_active + 1);
        let active_snap = snapshots.pop().expect("non-empty snapshots");
        let _ = self.swap_active_tab_with(active_snap);
        self.tabs_before = snapshots;
        self.tabs_after = after_snaps;

        let page_cache_bytes = self.config.memory_profile.page_cache_bytes();
        let max_undo_steps = self.config.memory_profile.max_undo_steps();
        for (tab, diff_path) in self.tabs_before.iter_mut().zip(diff_paths.iter()).chain(
            self.tabs_after
                .iter_mut()
                .zip(diff_paths.iter().skip(target_active + 1)),
        ) {
            if let Some(dp) = diff_path
                && let Ok(right_doc) = open_regular_file(dp, true, page_cache_bytes, max_undo_steps)
            {
                let mut right_renderer = HexGridRenderer::new();
                let bpr = self.grid_config.bytes_per_row;
                let right_max = total_rows_for(right_doc.len(), bpr)
                    .saturating_sub(self.grid_config.visible_rows as u64);
                let right_top_row = tab.top_row.min(right_max);
                let mut right_cfg = self.grid_config;
                right_cfg.base_address = 0;
                let right_rendered_grid = right_renderer.render_with_overlays(
                    &right_doc,
                    &[],
                    GridOverlays {
                        palette: GridPalette::for_mode(self.theme_mode),
                        ..Default::default()
                    },
                    &right_cfg,
                    &HexGridState {
                        top_row: right_top_row,
                        cursor: 0,
                        selection: None,
                        active_pane: ActivePane::Hex,
                        nibble_low: false,
                        edit_mode: EditMode::Overwrite,
                    },
                );
                tab.diff = Some(DiffSession {
                    right_doc,
                    right_label: format!("Target (Right): {}", dp.display()),
                    is_unsaved_diff: false,
                    right_renderer,
                    right_rendered_grid,
                    right_top_row,
                    right_cursor: 0,
                    right_selection: None,
                    right_selection_anchor: None,
                    right_hovered_point: None,
                    right_hovered_offset: None,
                    mode: DiffMode::Auto,
                    result: None,
                    left_diff_spans: Vec::new(),
                    right_diff_spans: Vec::new(),
                    active_hunk: None,
                    hunks_drawer_open: false,
                    sync_scroll: true,
                    diff_gen: 0,
                    diff_left_epoch: tab.doc.edit_epoch(),
                    diff_cancel: None,
                });
            }
        }

        if let Some(dp) = target_diff_path
            && let Ok(right_doc) = self.open_doc_with_budget(&dp, true)
        {
            let label = format!("Target (Right): {}", dp.display());
            self.init_diff_session(right_doc, label, false);
        }

        self.grid_config.base_address = self.base_address;
        self.base_address_input = format!("0x{:X}", self.base_address);
        self.crc_result = None;
        self.results_filter_focused = false;
        self.recompute_grid_layout();

        let bpr = self.grid_config.bytes_per_row;
        let vis_rows = self.grid_config.visible_rows as u64;
        for tab in self
            .tabs_before
            .iter_mut()
            .chain(self.tabs_after.iter_mut())
        {
            let max_row = total_rows_for(tab.doc.len(), bpr).saturating_sub(vis_rows);
            tab.top_row = tab.top_row.min(max_row);
            if let Some(d) = &mut tab.diff {
                let r_max = total_rows_for(d.right_doc.len(), bpr).saturating_sub(vis_rows);
                d.right_top_row = tab.top_row.min(r_max);
            }
        }
        self.top_row = self.top_row.min(self.max_top_row());
        if let Some(d) = &mut self.diff {
            let r_max = total_rows_for(d.right_doc.len(), bpr).saturating_sub(vis_rows);
            d.right_top_row = d.right_top_row.min(r_max);
        }
        self.refresh_grid();
        self.refresh_right_grid();

        let opened = self.tab_count();
        // A workspace from someone else can list any file the user may write, such as
        // ~/.ssh/authorized_keys, with `read_only = false`: never open one writable silently.
        let tabs_note = match first_writable.filter(|_| !is_session_file) {
            Some((first, _)) if writable == 1 => format!("{opened} tab(s), 1 writable: {first}"),
            Some((first, true)) => format!(
                "{opened} tab(s), {writable} writable, first outside the workspace's folder: {first}"
            ),
            Some((first, false)) => format!("{opened} tab(s), {writable} writable, first: {first}"),
            None => format!("{opened} tab(s)"),
        };
        load_notes.insert(0, tabs_note);
        self.status_message = format!(
            "Opened workspace {} ({})",
            path.display(),
            load_notes.join("; ")
        );
        append_status_note(&mut self.status_message, bookmark_warning.as_deref());

        let mut tasks = vec![
            self.refresh_selection_stats(),
            self.spawn_parse_task(),
            self.spawn_minimap_task(),
        ];
        if self.diff.is_some() {
            tasks.push(self.spawn_diff_task());
        }
        self.persist_last_session();
        (true, Task::batch(tasks))
    }

    fn refresh_right_grid(&mut self) {
        let Some(diff) = &mut self.diff else {
            return;
        };
        let state = HexGridState {
            top_row: diff.right_top_row,
            cursor: diff.right_cursor,
            selection: diff.right_selection,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
        };
        let mut right_cfg = self.grid_config;
        if !diff.is_unsaved_diff {
            right_cfg.base_address = 0;
        }
        diff.right_rendered_grid = diff.right_renderer.render_with_overlays(
            &diff.right_doc,
            &[],
            GridOverlays {
                diff_spans: &diff.right_diff_spans,
                palette: GridPalette::for_mode(self.theme_mode),
                ..Default::default()
            },
            &right_cfg,
            &state,
        );
    }

    fn toggle_inspector_bit(&mut self, bit: u8) -> Task<Message> {
        if self.doc.read_only() {
            self.status_message = "Read-only mode: bit toggle disabled".to_owned();
            return Task::none();
        }
        if bit > 7 || self.cursor >= self.doc.len() {
            return Task::none();
        }
        let Ok(bytes) = self.doc.read_vec(self.cursor, 1) else {
            return Task::none();
        };
        let Some(&orig) = bytes.first() else {
            return Task::none();
        };
        let next = orig ^ (1u8 << bit);
        if let Err(err) = self.doc.overwrite(self.cursor, &[next]) {
            self.status_message = format!("Bit toggle failed: {err}");
            return Task::none();
        }
        self.inspector_edit = None;
        self.nibble_low = false;
        self.refresh_grid();
        self.status_message = format!(
            "Toggled bit {bit} at 0x{:X} (0x{orig:02X} -> 0x{next:02X})",
            self.cursor
        );
        self.after_doc_edit_tasks()
    }

    fn copy_digest(&mut self, kind: DigestKind) -> Task<Message> {
        let Some((_, _, _, stats)) = &self.selection_stats else {
            return Task::none();
        };
        let (label, value) = match kind {
            DigestKind::Crc32 => ("CRC32", format!("{:08x}", stats.crc32)),
            DigestKind::Crc32c => ("CRC32C", format!("{:08x}", stats.crc32c)),
            DigestKind::Crc16 => ("CRC16", format!("{:04x}", stats.crc16_ccitt)),
            DigestKind::Crc64 => ("CRC64-XZ", format!("{:016x}", stats.crc64_xz)),
            DigestKind::Adler32 => ("Adler32", format!("{:08x}", stats.adler32)),
            DigestKind::Md5 => ("MD5", stats.md5_hex()),
            DigestKind::Sha1 => ("SHA-1", stats.sha1_hex()),
            DigestKind::Sha256 => ("SHA-256", stats.sha256_hex()),
            DigestKind::Sha512 => ("SHA-512", stats.sha512_hex()),
            DigestKind::Blake3 => ("BLAKE3", stats.blake3_hex()),
        };
        self.status_message = format!("Copied {label} ({value})");
        clipboard::write(value)
    }

    fn start_find_all(&mut self) -> Task<Message> {
        let query = match self.build_search_query() {
            Ok(q) => q,
            Err(e) => {
                self.status_message = e;
                return Task::none();
            }
        };
        if self.refuse_while_saving_or_replacing("finding all matches") {
            return Task::none();
        }
        if let Some(prev) = self.active_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        self.op_gen = self.op_gen.saturating_add(1);
        let generation = self.op_gen;
        let revision = self.doc.edit_epoch();
        let cancel = Arc::new(AtomicBool::new(false));
        self.active_cancel = Some(Arc::clone(&cancel));
        let snap = self.doc.snapshot();
        let total = snap.len();
        self.active_progress = Some(OpProgress {
            label: "Finding All".to_owned(),
            current: 0,
            total,
        });
        self.status_message = "Scanning all matches...".to_owned();

        Task::stream(stream::channel(32, async move |mut sender| {
            let (done_tx, done_rx) = oneshot::channel();
            let mut progress_tx = sender.clone();

            std::thread::spawn(move || {
                let mut last_sent = Instant::now() - Duration::from_secs(1);
                let results =
                    search_all_matches(&snap, &query, 0, MAX_FIND_ALL_RESULTS, &cancel, |p| {
                        if last_sent.elapsed() >= Duration::from_millis(40) {
                            last_sent = Instant::now();
                            let _ = progress_tx.try_send(Message::SearchProgress(
                                generation,
                                p.scanned_bytes,
                                total,
                            ));
                        }
                    })
                    .map_err(|e| format!("Find All stopped: {e}"));

                let _ = done_tx.send(Message::FindAllCompleted {
                    generation,
                    revision,
                    results,
                });
            });

            if let Ok(done_msg) = done_rx.await {
                let _ = sender.send(done_msg).await;
            }
        }))
    }

    fn start_extract_strings(&mut self) -> Task<Message> {
        let min_len = self.strings_min_len.trim().parse::<usize>().unwrap_or(0);
        if min_len == 0 {
            self.status_message = "Strings min length must be >= 1".to_owned();
            return Task::none();
        }
        if !self.strings_ascii && !self.strings_utf16_le && !self.strings_utf16_be {
            self.status_message = "Enable at least one string encoding".to_owned();
            return Task::none();
        }
        if self.refuse_while_saving_or_replacing("extracting strings") {
            return Task::none();
        }
        if let Some(prev) = self.active_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        self.op_gen = self.op_gen.saturating_add(1);
        let generation = self.op_gen;
        let revision = self.doc.edit_epoch();
        let cancel = Arc::new(AtomicBool::new(false));
        self.active_cancel = Some(Arc::clone(&cancel));
        let snap = self.doc.snapshot();
        let total = snap.len();
        let opts = StringExtractOptions {
            min_len,
            max_results: MAX_FIND_ALL_RESULTS,
            ascii: self.strings_ascii,
            utf16_le: self.strings_utf16_le,
            utf16_be: self.strings_utf16_be,
            ..StringExtractOptions::default()
        };
        self.active_progress = Some(OpProgress {
            label: "Extracting Strings".to_owned(),
            current: 0,
            total,
        });
        self.status_message = "Extracting strings...".to_owned();

        Task::stream(stream::channel(32, async move |mut sender| {
            let (done_tx, done_rx) = oneshot::channel();
            let mut progress_tx = sender.clone();

            std::thread::spawn(move || {
                let mut last_sent = Instant::now() - Duration::from_secs(1);
                let result = extract_strings(&snap, opts, &cancel, |p| {
                    if last_sent.elapsed() >= Duration::from_millis(40) {
                        last_sent = Instant::now();
                        let _ = progress_tx.try_send(Message::SearchProgress(
                            generation,
                            p.scanned_bytes,
                            total,
                        ));
                    }
                })
                .map_err(|e| format!("String extraction stopped: {e}"));

                let _ = done_tx.send(Message::StringsExtracted {
                    generation,
                    revision,
                    result,
                });
            });

            if let Ok(done_msg) = done_rx.await {
                let _ = sender.send(done_msg).await;
            }
        }))
    }

    fn parse_fill_pattern(&self) -> Result<FillPattern, String> {
        match self.fill_pattern_kind {
            FillPatternKind::Hex => {
                let bytes = parse_hex_pattern(&self.fill_pattern_input)
                    .map_err(|e| format!("Fill hex error: {e}"))?;
                Ok(FillPattern::Bytes(bytes))
            }
            FillPatternKind::Incrementing => {
                let parts: Vec<&str> = self.fill_pattern_input.split(',').collect();
                if parts.len() > 2 {
                    return Err("Incrementing pattern expects `start` or `start, step`".to_owned());
                }
                let start = parse_u8_expr(parts[0])?;
                let step = if parts.len() == 2 {
                    parse_u8_expr(parts[1])?
                } else {
                    1
                };
                Ok(FillPattern::Incrementing { start, step })
            }
        }
    }

    fn apply_fill_or_insert(&mut self) -> Task<Message> {
        if self.doc.read_only() {
            self.status_message = "Read-only mode: edit disabled".to_owned();
            return Task::none();
        }
        let pattern = match self.parse_fill_pattern() {
            Ok(p) => p,
            Err(e) => {
                self.status_message = e;
                return Task::none();
            }
        };

        let msg = match self.fill_mode {
            FillModeChoice::FillSelection => {
                if self.doc.is_empty() {
                    self.status_message = "Document is empty".to_owned();
                    return Task::none();
                }
                let (s, e) = match self.selection {
                    Some((a, b)) => {
                        if a <= b {
                            (a, b)
                        } else {
                            (b, a)
                        }
                    }
                    None => (
                        self.cursor.min(self.doc.len() - 1),
                        self.cursor.min(self.doc.len() - 1),
                    ),
                };
                match self.doc.fill_range(s, e, &pattern) {
                    Ok(n) => format!("Filled {n} byte(s) at 0x{s:X}..=0x{e:X}"),
                    Err(err) => {
                        self.status_message = format!("Fill failed: {err}");
                        return Task::none();
                    }
                }
            }
            FillModeChoice::InsertBlock => {
                let count = match parse_u64_expr(&self.fill_count_input) {
                    Ok(c) if c > 0 => c,
                    Ok(_) => {
                        self.status_message = "Insert count must be > 0".to_owned();
                        return Task::none();
                    }
                    Err(e) => {
                        self.status_message = format!("Insert count error: {e}");
                        return Task::none();
                    }
                };
                let at = self.cursor.min(self.doc.len());
                match self.doc.insert_pattern(at, count, &pattern) {
                    Ok(n) => {
                        self.selection = Some((at, at + n - 1));
                        self.selection_anchor = Some(at);
                        format!("Inserted {n} byte(s) at 0x{at:X}")
                    }
                    Err(err) => {
                        self.status_message = format!("Insert failed: {err}");
                        return Task::none();
                    }
                }
            }
        };

        self.inspector_edit = None;
        self.nibble_low = false;
        self.ensure_cursor_visible();
        self.refresh_grid();
        self.status_message = msg;
        self.after_doc_edit_tasks()
    }

    fn apply_transform(&mut self) -> Task<Message> {
        if self.doc.read_only() {
            self.status_message = "Read-only mode: transform disabled".to_owned();
            return Task::none();
        }
        if self.doc.is_empty() {
            self.status_message = "Document is empty".to_owned();
            return Task::none();
        }
        let transform = match self.transform_choice {
            TransformChoice::Xor => match parse_hex_pattern(&self.transform_param_input) {
                Ok(key) => ByteTransform::Xor(key),
                Err(e) => {
                    self.status_message = format!("XOR key error: {e}");
                    return Task::none();
                }
            },
            TransformChoice::Not => ByteTransform::Not,
            TransformChoice::And => match parse_u8_expr(&self.transform_param_input) {
                Ok(v) => ByteTransform::And(v),
                Err(e) => {
                    self.status_message = e;
                    return Task::none();
                }
            },
            TransformChoice::Or => match parse_u8_expr(&self.transform_param_input) {
                Ok(v) => ByteTransform::Or(v),
                Err(e) => {
                    self.status_message = e;
                    return Task::none();
                }
            },
            TransformChoice::Add => match parse_u8_expr(&self.transform_param_input) {
                Ok(v) => ByteTransform::Add(v),
                Err(e) => {
                    self.status_message = e;
                    return Task::none();
                }
            },
            TransformChoice::Sub => match parse_u8_expr(&self.transform_param_input) {
                Ok(v) => ByteTransform::Sub(v),
                Err(e) => {
                    self.status_message = e;
                    return Task::none();
                }
            },
            TransformChoice::ShiftLeft => match parse_u8_expr(&self.transform_param_input) {
                Ok(v) => ByteTransform::ShiftLeft(v),
                Err(e) => {
                    self.status_message = e;
                    return Task::none();
                }
            },
            TransformChoice::ShiftRight => match parse_u8_expr(&self.transform_param_input) {
                Ok(v) => ByteTransform::ShiftRight(v),
                Err(e) => {
                    self.status_message = e;
                    return Task::none();
                }
            },
            TransformChoice::RotateLeft => match parse_u8_expr(&self.transform_param_input) {
                Ok(v) => ByteTransform::RotateLeft(v),
                Err(e) => {
                    self.status_message = e;
                    return Task::none();
                }
            },
            TransformChoice::RotateRight => match parse_u8_expr(&self.transform_param_input) {
                Ok(v) => ByteTransform::RotateRight(v),
                Err(e) => {
                    self.status_message = e;
                    return Task::none();
                }
            },
            TransformChoice::Swap16 => ByteTransform::ByteSwap16,
            TransformChoice::Swap32 => ByteTransform::ByteSwap32,
            TransformChoice::Swap64 => ByteTransform::ByteSwap64,
        };

        let (s, e) = match self.selection {
            Some((a, b)) => {
                if a <= b {
                    (a, b)
                } else {
                    (b, a)
                }
            }
            None => (
                self.cursor.min(self.doc.len() - 1),
                self.cursor.min(self.doc.len() - 1),
            ),
        };

        match self.doc.transform_range(s, e, &transform) {
            Ok(n) => {
                self.inspector_edit = None;
                self.nibble_low = false;
                self.refresh_grid();
                self.status_message = format!(
                    "Applied {} to {n} byte(s) at 0x{s:X}..=0x{e:X}",
                    self.transform_choice
                );
                self.after_doc_edit_tasks()
            }
            Err(err) => {
                self.status_message = format!("Transform failed: {err}");
                Task::none()
            }
        }
    }

    fn start_custom_crc(&mut self) -> Task<Message> {
        let width: u8 = match self.crc_width.trim().parse::<u8>() {
            Ok(w) if (1..=64).contains(&w) => w,
            _ => {
                self.status_message = "CRC width must be 1..=64".to_owned();
                return Task::none();
            }
        };
        let poly = match parse_u64_expr(&self.crc_poly) {
            Ok(v) => v,
            Err(e) => {
                self.status_message = format!("Poly error: {e}");
                return Task::none();
            }
        };
        let init = match parse_u64_expr(&self.crc_init) {
            Ok(v) => v,
            Err(e) => {
                self.status_message = format!("Init error: {e}");
                return Task::none();
            }
        };
        let xorout = match parse_u64_expr(&self.crc_xorout) {
            Ok(v) => v,
            Err(e) => {
                self.status_message = format!("XorOut error: {e}");
                return Task::none();
            }
        };
        let params = CrcParams {
            width,
            poly,
            init,
            refin: self.crc_refin,
            refout: self.crc_refout,
            xorout,
        };
        let (start, len) = match self.selection {
            Some((a, b)) => {
                let (s, e) = if a <= b { (a, b) } else { (b, a) };
                (s, e - s + 1)
            }
            None => (0, self.doc.len()),
        };
        let max_auto = self.config.memory_profile.max_auto_stats_bytes();
        if len > max_auto {
            self.status_message = format!(
                "CRC range exceeds {} limit; select a smaller span",
                fmt_bytes_human(max_auto)
            );
            return Task::none();
        }
        if self.refuse_while_saving_or_replacing("computing the CRC") {
            return Task::none();
        }
        if let Some(prev) = self.active_cancel.take() {
            prev.store(true, Ordering::Relaxed);
        }
        self.op_gen = self.op_gen.saturating_add(1);
        let generation = self.op_gen;
        let revision = self.doc.edit_epoch();
        let cancel = Arc::new(AtomicBool::new(false));
        self.active_cancel = Some(Arc::clone(&cancel));
        let snap = self.doc.snapshot();
        self.active_progress = Some(OpProgress {
            label: "Computing CRC".to_owned(),
            current: 0,
            total: len,
        });
        Task::perform(
            async move {
                let (done_tx, done_rx) = oneshot::channel();
                std::thread::spawn(move || {
                    let res = compute_custom_crc(&snap, start, len, params, &cancel)
                        .map_err(|e| format!("Custom CRC failed: {e}"));
                    let _ = done_tx.send(res);
                });
                let result = done_rx.await.unwrap_or_else(|_| {
                    Err("Custom CRC worker terminated unexpectedly".to_owned())
                });
                (generation, revision, width, result)
            },
            |(generation, revision, width, result)| Message::CustomCrcComputed {
                generation,
                revision,
                width,
                result,
            },
        )
    }

    fn view_diff_hunks_drawer(&self) -> Option<Element<'_, Message>> {
        let diff = self.diff.as_ref()?;
        if !diff.hunks_drawer_open {
            return None;
        }
        let mode = self.theme_mode;
        let writable = !self.doc.read_only();
        let hunk_count = diff.result.as_ref().map(|r| r.hunks.len()).unwrap_or(0);
        let header = row![
            text(format!("Diff Hunks ({hunk_count})")).size(12),
            Space::new().width(Length::Fill),
            button(text("Close").size(11))
                .padding([2, 6])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::ToggleDiffHunksDrawer),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        let body: Element<'_, Message> = if let Some(res) = &diff.result {
            if res.hunks.is_empty() {
                text("No differing hunks.").size(12).into()
            } else {
                let mut rows = column![].spacing(2);
                for (i, hunk) in res.hunks.iter().take(MAX_RESULTS_RENDERED).enumerate() {
                    let active = diff.active_hunk == Some(i);
                    let label = format!(
                        "#{}  {:?}  L:0x{:X} ({} B)  R:0x{:X} ({} B)",
                        i + 1,
                        hunk.kind,
                        hunk.left_offset,
                        hunk.left_len,
                        hunk.right_offset,
                        hunk.right_len
                    );
                    let mut merge_btn = button(text("Merge -> L").size(11))
                        .padding([2, 6])
                        .style(move |_, s| theme::pill_button(mode, false, s));
                    if writable {
                        merge_btn = merge_btn.on_press(Message::DiffMergeHunkToLeft(i));
                    }
                    rows = rows.push(
                        row![
                            button(text(label).size(11))
                                .padding([2, 6])
                                .width(Length::Fill)
                                .style(move |_, s| theme::subtle_button(mode, active, s))
                                .on_press(Message::DiffJumpHunk(i)),
                            merge_btn,
                        ]
                        .spacing(6)
                        .align_y(Alignment::Center),
                    );
                }
                scrollable(rows).height(Length::Fill).into()
            }
        } else {
            text("Computing diff hunks...").size(12).into()
        };

        Some(
            container(column![header, body].spacing(4))
                .padding(6)
                .width(Length::Fill)
                .height(Length::Fixed(164.0))
                .style(move |_| theme::panel_card(mode))
                .into(),
        )
    }

    fn view_results_drawer(&self) -> Option<Element<'_, Message>> {
        if !self.results_open {
            return None;
        }
        let mode = self.theme_mode;
        let match_count = self.find_results.as_ref().map(|v| v.len()).unwrap_or(0);
        let string_count = self
            .extracted_strings
            .as_ref()
            .map(|(v, _)| v.len())
            .unwrap_or(0);

        let mut header = row![
            button(text(format!("Matches ({match_count})")).size(12))
                .style(move |_, s| theme::pill_button(
                    mode,
                    self.results_tab == ResultsTab::Matches,
                    s
                ))
                .on_press(Message::SetResultsTab(ResultsTab::Matches)),
            button(text(format!("Strings ({string_count})")).size(12))
                .style(move |_, s| theme::pill_button(
                    mode,
                    self.results_tab == ResultsTab::Strings,
                    s
                ))
                .on_press(Message::SetResultsTab(ResultsTab::Strings)),
        ]
        .spacing(6)
        .align_y(Alignment::Center);

        if self.results_tab == ResultsTab::Strings {
            header = header.push(
                text_input("Filter strings...", &self.results_filter)
                    .id(Id::new(STRINGS_FILTER_ID))
                    .on_input(Message::ResultsFilterChanged)
                    .width(Length::Fixed(220.0))
                    .size(12),
            );
        }

        let body: Element<'_, Message> = match self.results_tab {
            ResultsTab::Matches => {
                if let Some(matches) = &self.find_results {
                    if matches.is_empty() {
                        text("No matches found.").size(12).into()
                    } else {
                        let shown = matches.len().min(MAX_RESULTS_RENDERED);
                        let mut rows = column![].spacing(2);
                        for (idx, m) in matches.iter().take(MAX_RESULTS_RENDERED).enumerate() {
                            let preview = self
                                .doc
                                .read_vec(m.offset, m.len.clamp(1, 16))
                                .map(|b| format_bytes(&b, nybble_core::CopyFormat::SpacedHex))
                                .unwrap_or_default();
                            rows = rows.push(
                                button(
                                    text(format!(
                                        "#{}  0x{:08X}  ({} B)  {}",
                                        idx + 1,
                                        m.offset,
                                        m.len,
                                        preview
                                    ))
                                    .size(11),
                                )
                                .padding([2, 6])
                                .width(Length::Fill)
                                .style(move |_, s| {
                                    theme::subtle_button(mode, self.cursor == m.offset, s)
                                })
                                .on_press(Message::JumpResult {
                                    offset: m.offset,
                                    len: m.len,
                                }),
                            );
                        }
                        if matches.len() > shown {
                            rows = rows.push(
                                text(format!(
                                    "Showing first {shown} of {} matches",
                                    matches.len()
                                ))
                                .size(11)
                                .color(theme::muted_text_color(mode)),
                            );
                        }
                        scrollable(rows).height(Length::Fill).into()
                    }
                } else {
                    text("Run Find All to list matches.").size(12).into()
                }
            }
            ResultsTab::Strings => {
                if let Some((items, truncated)) = &self.extracted_strings {
                    let needle = self.results_filter.trim().to_ascii_lowercase();
                    let filtered: Vec<&ExtractedString> = items
                        .iter()
                        .filter(|s| {
                            needle.is_empty() || s.text.to_ascii_lowercase().contains(&needle)
                        })
                        .collect();
                    if filtered.is_empty() {
                        text("No strings match the current filter.").size(12).into()
                    } else {
                        let shown = filtered.len().min(MAX_RESULTS_RENDERED);
                        let mut rows = column![].spacing(2);
                        for item in filtered.iter().take(MAX_RESULTS_RENDERED) {
                            let off = item.offset;
                            let byte_len = item.byte_len;
                            let preview = truncate_chars(&item.text, 100);
                            rows = rows.push(
                                button(
                                    text(format!(
                                        "0x{off:08X}  [{} | {} B]  {preview}",
                                        item.encoding.label(),
                                        byte_len
                                    ))
                                    .size(11),
                                )
                                .padding([2, 6])
                                .width(Length::Fill)
                                .style(move |_, s| {
                                    theme::subtle_button(mode, self.cursor == off, s)
                                })
                                .on_press(Message::JumpResult {
                                    offset: off,
                                    len: byte_len,
                                }),
                            );
                        }
                        if filtered.len() > shown || *truncated {
                            rows = rows.push(
                                text(format!(
                                    "Showing {shown} of {} filtered string(s){}",
                                    filtered.len(),
                                    if *truncated { " (scan capped)" } else { "" }
                                ))
                                .size(11)
                                .color(theme::muted_text_color(mode)),
                            );
                        }
                        scrollable(rows).height(Length::Fill).into()
                    }
                } else {
                    text("Use Tools > Extract Strings... to scan printable strings.")
                        .size(12)
                        .into()
                }
            }
        };

        header = header.push(Space::new().width(Length::Fill)).push(
            button(text("Close").size(11))
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::CloseResultsDrawer),
        );

        Some(
            container(column![header, body].spacing(4))
                .padding([4, 8])
                .width(Length::Fill)
                .height(Length::Fixed(170.0))
                .style(move |_| theme::toolbar_panel(mode))
                .into(),
        )
    }
}

/// Finds the matches that Replace All changes, or says why it changes nothing. It never changes
/// only some of them: a second run would then replace parts of the first replacements.
fn find_matches_to_replace(
    source: &dyn ByteSource,
    query: &SearchQuery,
    max_places: usize,
    cancel: &AtomicBool,
    on_progress: impl FnMut(SearchProgress),
) -> Result<MatchRuns, String> {
    let mut matches = MatchRuns::default();
    let mut refusal = None;
    for_each_match(source, query, cancel, on_progress, |hit| {
        if !matches.push(hit) {
            refusal = Some("Regex Replace All requires fixed-length matches (use Replace step-by-step for variable-length matches)".to_owned());
        } else if matches.runs().len() > max_places {
            refusal = Some(format!(
                "Nothing replaced: Replace All changes at most {max_places} separate matches"
            ));
        }
        refusal.is_none()
    })
    .map_err(|e| format!("Replace All stopped: {e}"))?;
    refusal.map_or(Ok(matches), Err)
}

fn total_rows_for(doc_len: u64, bytes_per_row: usize) -> u64 {
    doc_len.max(1).div_ceil(bytes_per_row.max(1) as u64)
}

fn scroll_row_value(cur: u64, delta: i64, max_top: u64) -> u64 {
    if delta >= 0 {
        cur.saturating_add(delta as u64).min(max_top)
    } else {
        cur.saturating_sub(delta.unsigned_abs())
    }
}

fn write_bytes_atomic(dest: &Path, bytes: &[u8]) -> std::io::Result<()> {
    nybble_core::document::write_file_atomic(
        dest,
        bytes,
        nybble_core::document::NewFileMode::Shared,
    )
}

impl TabSnapshot {
    fn new_empty(
        doc: Document,
        explicit_format: Option<FormatKind>,
        status_message: String,
    ) -> Self {
        Self {
            doc,
            tab_title: None,
            parsed: ParsedDocument::empty(),
            needs_parse: true,
            needs_minimap: true,
            spans: Vec::new(),
            expanded_nodes: HashSet::new(),
            explicit_schema: None,
            explicit_schema_path: None,
            explicit_format,
            hovered_point: None,
            hovered_offset: None,
            diff: None,
            split: None,
            top_row: 0,
            cursor: 0,
            selection_anchor: None,
            selection: None,
            active_pane: ActivePane::Hex,
            nibble_low: false,
            edit_mode: EditMode::Overwrite,
            inspector_edit: None,
            node_edit: None,
            base_address: 0,
            minimap_buckets: Vec::new(),
            selection_stats: None,
            file_stats_requested: false,
            stats_notice: None,
            external_change_detected: false,
            watch_mode: false,
            watch_reload_count: 0,
            watch_delta: None,
            watch_prev_doc: None,
            bookmarks: Vec::new(),
            bookmark_input: String::new(),
            bookmark_color: BookmarkColor::Amber,
            find_results: None,
            extracted_strings: None,
            results_tab: ResultsTab::Matches,
            results_filter: String::new(),
            results_open: false,
            nav_back: Vec::new(),
            nav_forward: Vec::new(),
            status_message,
        }
    }
}

fn collect_palette_nodes(
    node: &StructureNode,
    prefix: &str,
    out: &mut Vec<PaletteItem<Message>>,
    cap: usize,
) {
    if out.len() >= cap {
        return;
    }
    let path = if prefix.is_empty() {
        node.name.clone()
    } else {
        format!("{prefix}/{}", node.name)
    };
    out.push(PaletteItem {
        category: PaletteCategory::Structure,
        title: path.clone(),
        detail: format!("0x{:X} ({} B) — {}", node.offset, node.length, node.summary),
        keywords: format!("node tree 0x{:X} {}", node.offset, node.name),
        shortcut: None,
        action: Message::TreeSelectNode {
            offset: node.offset,
            length: node.length,
        },
    });
    for child in &node.children {
        if out.len() >= cap {
            break;
        }
        collect_palette_nodes(child, &path, out, cap);
    }
}

fn tab_label(doc: &Document, custom_title: Option<&str>) -> String {
    if let Some(name) = doc
        .path()
        .and_then(|p| p.file_name())
        .and_then(|n| n.to_str())
    {
        return name.to_owned();
    }
    if let Some(title) = custom_title {
        return title.to_owned();
    }
    if doc.is_empty() {
        "Untitled".to_owned()
    } else {
        "Untitled (Demo PNG)".to_owned()
    }
}

#[cfg(test)]
fn parse_document_for_state(
    source: &dyn ByteSource,
    explicit_format: Option<FormatKind>,
    explicit_schema: Option<&SchemaSpec>,
    registry: &SchemaRegistry,
) -> ParsedDocument {
    parse_document_for_path(source, None, explicit_format, explicit_schema, registry)
}

fn parse_document_for_path(
    source: &dyn ByteSource,
    path: Option<&Path>,
    explicit_format: Option<FormatKind>,
    explicit_schema: Option<&SchemaSpec>,
    registry: &SchemaRegistry,
) -> ParsedDocument {
    if let Some(fmt) = explicit_format {
        return ParsedDocument::parse_with_format(source, fmt, ParseLimits::default());
    }
    match explicit_schema {
        Some(spec) => ParsedDocument::parse_with_schema(source, ParseLimits::default(), spec),
        None => ParsedDocument::parse_with_schemas_for_path(
            source,
            path,
            ParseLimits::default(),
            registry,
        ),
    }
}

/// Appends " · built-in schema" to the format label when one of `builtins` produced
/// `parsed`, so the Structure header does not present a built-in match as a user schema.
fn mark_builtin_schema_label(
    parsed: &mut ParsedDocument,
    source: &dyn ByteSource,
    path: Option<&Path>,
    explicit_schema: Option<&Arc<SchemaSpec>>,
    registry: &SchemaRegistry,
    builtins: &[Arc<SchemaSpec>],
) {
    if parsed.format != FormatKind::Custom {
        return;
    }
    // Without an explicit schema, a custom parse came from the first override match or else
    // the first auto-detect match (as in `ParsedDocument::parse_with_schemas_for_path`).
    let used = match explicit_schema {
        Some(spec) => Some(Arc::clone(spec)),
        None => registry
            .find_override_matching(source, path)
            .or_else(|| registry.find_matching_for_path(source, path)),
    };
    if used.is_some_and(|spec| is_builtin(builtins, &spec)) {
        parsed.format_label.push_str(" · built-in schema");
    }
}

fn sanitize_schema_filename(raw: &str) -> String {
    let mut out = String::new();
    let mut prev_dash = true;
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() {
            out.push(ch);
            prev_dash = false;
        } else if (ch == '-' || ch == '_' || ch.is_whitespace() || ch == '.') && !prev_dash {
            out.push('-');
            prev_dash = true;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        "custom-schema".to_owned()
    } else {
        out
    }
}

fn open_folder_in_os(dir: &Path) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    let mut cmd = {
        let mut c = std::process::Command::new("open");
        c.arg(dir);
        c
    };
    #[cfg(target_os = "windows")]
    let mut cmd = {
        let mut c = std::process::Command::new("explorer");
        c.arg(dir);
        c
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut cmd = {
        let mut c = std::process::Command::new("xdg-open");
        c.arg(dir);
        c
    };
    cmd.spawn().map(|_| ()).map_err(|e| e.to_string())
}

fn pick_install_schema_task() -> Task<Message> {
    Task::perform(
        async {
            rfd::AsyncFileDialog::new()
                .add_filter("Nybble Schema (TOML)", &["toml"])
                .pick_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        Message::InstallSchemaPicked,
    )
}

fn pick_import_ksy_task() -> Task<Message> {
    Task::perform(
        async {
            rfd::AsyncFileDialog::new()
                .add_filter("Kaitai Struct Schema (.ksy)", &["ksy", "yaml", "yml"])
                .pick_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        Message::ImportKsyPicked,
    )
}

fn pick_export_hex_dump_task() -> Task<Message> {
    Task::perform(
        async {
            rfd::AsyncFileDialog::new()
                .add_filter("Hex Dump Text", &["txt", "hex", "dump"])
                .add_filter("Markdown Table", &["md"])
                .set_file_name("hexdump.txt")
                .save_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        Message::ExportHexDumpPicked,
    )
}

/// Opens `path` as a document once [`ensure_regular_file`] accepts it.
fn open_regular_file(
    path: &Path,
    read_only: bool,
    page_cache_bytes: usize,
    max_undo_steps: Option<usize>,
) -> Result<Document, nybble_core::CoreError> {
    ensure_regular_file(path)?;
    Document::open_with_limits(path, read_only, page_cache_bytes, max_undo_steps)
}

/// Rejects anything but a regular file (after following symlinks). Opening a FIFO blocks the UI
/// thread until a writer appears, and directories and devices have no file length to page through.
fn ensure_regular_file(path: &Path) -> std::io::Result<()> {
    let meta = std::fs::metadata(path)?;
    if meta.is_file() {
        return Ok(());
    }
    let what = if meta.is_dir() {
        "a directory, not a regular file"
    } else {
        "not a regular file (FIFO, socket or device)"
    };
    Err(std::io::Error::new(std::io::ErrorKind::InvalidInput, what))
}

/// Fails, with the status message to show, for a workspace file that cannot be loaded anyway: one
/// that is not a regular file (reading a FIFO would block the UI thread until a writer appears)
/// or is too large (see [`WorkspaceFile::check_size`]). Checked before asking to save changes.
fn ensure_workspace_file(path: &Path) -> Result<(), String> {
    ensure_regular_file(path)
        .map_err(|err| format!("failed to read workspace {}: {err}", status_path_text(path)))?;
    WorkspaceFile::check_size(path)
}

/// Appends `note`, if any, to a status line as one more ` | `-separated part.
fn append_status_note(status: &mut String, note: Option<&str>) {
    if let Some(note) = note {
        status.push_str(" | ");
        status.push_str(note);
    }
}

/// What an integrity check left unchecked, if anything, as a note for the status line.
fn not_checked_note(report: &IntegrityReport) -> Option<String> {
    (!report.unchecked.is_empty()).then(|| format!("Not checked: {}", report.unchecked.join("; ")))
}

/// `path` made absolute against the current directory (unchanged if that fails).
fn absolute_path(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// `path` with symlinks resolved when it exists (absolute otherwise), for telling whether two
/// paths name the same file.
fn file_identity(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| absolute_path(path))
}

/// `path` for a status message: at most its last 96 characters, as a path given on the command
/// line can be of any length.
fn status_path_text(path: &Path) -> String {
    truncate_chars_from_left(&path.display().to_string(), 96)
}

/// The name of the file at `path` for a status message, at most its last 96 characters, or the
/// end of the whole path when it has no name (as `..` has not).
fn status_file_name_text(path: &Path) -> String {
    match path.file_name() {
        Some(name) => truncate_chars_from_left(&name.to_string_lossy(), 96),
        None => status_path_text(path),
    }
}

/// `err`, an error from loading the schema folder `dir`, without the folder's part of the path of
/// the file it is about: the error then starts with the file's name, which a cut that keeps the
/// start of an error keeps (see [`error_text_within`]), where a long folder path would push it
/// out. An error that does not start with the path of a file in `dir` is returned whole.
fn without_schema_folder<'a>(err: &'a str, dir: &Path) -> &'a str {
    // Each error names its file by `dir` joined with the file's name, so it starts with the text
    // of `dir` joined with any name, without that name.
    let joined = dir.join("x").display().to_string();
    let folder = joined.strip_suffix('x').unwrap_or(&joined);
    err.strip_prefix(folder).unwrap_or(err)
}

/// `s` cut to its last `max_chars` characters, after "...", when it is longer: for a path, whose
/// file name is at the end.
fn truncate_chars_from_left(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    let tail: String = s.chars().skip(count - max_chars).collect();
    format!("...{tail}")
}

/// The error a copy format returned in place of the copied text, without its `ERROR: ` prefix:
/// Intel HEX and S-Record addresses are 32 bits, so for data that extends past 4 GiB their
/// encoders return one `ERROR: ...` line instead of records (see [`format_bytes_at`]).
fn copy_format_error(fmt: CopyFormat, text: &str) -> Option<&str> {
    match fmt {
        CopyFormat::IntelHex | CopyFormat::SRecord => text.strip_prefix("ERROR: "),
        _ => None,
    }
}

/// Most characters of an error's text that a status message quotes. An error can quote a whole
/// line of the schema or patch file or of the pasted text it is about, and a line can be
/// megabytes long, as can the text typed or pasted into a field that an error about it quotes.
const MAX_STATUS_ERROR_CHARS: usize = 300;

/// Most characters of a bookmark label that a status message quotes: a label can be pasted text
/// of any length.
const MAX_STATUS_LABEL_CHARS: usize = 80;

/// The text of `err` for a status message, at most [`MAX_STATUS_ERROR_CHARS`] characters. A
/// longer text keeps its first line, which says what failed and where, and its last line, which
/// says why, each cut in the middle when it is too long itself: the lines between them, such as
/// the line of a schema that a TOML parse error quotes and the caret line under it, are left out.
fn status_error_text(err: &impl std::fmt::Display) -> String {
    error_text_within(err, MAX_STATUS_ERROR_CHARS)
}

/// [`status_error_text`] with room for `max` characters, for the shorter error quotes of the
/// schema reload message and the Schema Manager.
fn error_text_within(err: &impl std::fmt::Display, max: usize) -> String {
    const GAP: &str = " ... ";
    let text = err.to_string();
    if text.chars().count() <= max {
        return text;
    }
    let mut lines = text.lines().filter(|line| !line.trim().is_empty());
    match (lines.next(), lines.next_back()) {
        (Some(first), Some(last)) => {
            let first = cut_middle(first, max / 2);
            let last = cut_middle(last, max - GAP.len() - first.chars().count());
            format!("{first}{GAP}{last}")
        }
        _ => cut_middle(&text, max),
    }
}

/// `s` if it has at most `max_chars` characters, else its first and last characters with `...`
/// between them, `max_chars` characters in all.
fn cut_middle(s: &str, max_chars: usize) -> String {
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_owned();
    }
    let kept = max_chars.saturating_sub(3);
    let head = kept / 2;
    let mut out: String = s.chars().take(head).collect();
    out.push_str("...");
    out.extend(s.chars().skip(count - (kept - head)));
    out
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let collected: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{collected}...")
    } else {
        collected
    }
}

fn resolve_goto_offset(
    raw: &str,
    cursor: u64,
    doc_len: u64,
    base_address: u64,
) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(va_raw) = trimmed.strip_prefix('@') {
        let va_expr = va_raw.trim();
        let va = if va_expr
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("base"))
        {
            let rest = va_expr[4..].trim();
            if rest.is_empty() {
                base_address
            } else if let Some(delta_raw) = rest.strip_prefix('+') {
                let delta = parse_u64_arg(delta_raw.trim())?;
                base_address
                    .checked_add(delta)
                    .ok_or_else(|| "virtual address overflow".to_owned())?
            } else if let Some(delta_raw) = rest.strip_prefix('-') {
                let delta = parse_u64_arg(delta_raw.trim())?;
                base_address.checked_sub(delta).ok_or_else(|| {
                    format!("virtual address underflows base address 0x{base_address:X}")
                })?
            } else {
                return Err(format!(
                    "expected @base, @base+<delta>, or @base-<delta>; got '@{va_expr}'"
                ));
            }
        } else {
            parse_u64_arg(va_expr)?
        };
        if va < base_address {
            return Err(format!(
                "virtual address 0x{va:X} is below base address 0x{base_address:X}"
            ));
        }
        let off = va - base_address;
        if doc_len == 0 {
            if off == 0 {
                return Ok(0);
            }
            return Err(format!(
                "virtual address 0x{va:X} (offset 0x{off:X}) exceeds empty file"
            ));
        }
        if off >= doc_len {
            return Err(format!(
                "virtual address 0x{va:X} (offset 0x{off:X}) exceeds file size {doc_len} B"
            ));
        }
        Ok(off)
    } else {
        parse_offset(trimmed, cursor, doc_len)
    }
}

fn resolve_goto_bound(
    raw: &str,
    cursor: u64,
    doc_len: u64,
    base_address: u64,
    allow_eof: bool,
) -> Result<u64, String> {
    let trimmed = raw.trim();
    if let Some(va_raw) = trimmed.strip_prefix('@') {
        let va_expr = va_raw.trim();
        let va = if va_expr
            .get(..4)
            .is_some_and(|p| p.eq_ignore_ascii_case("base"))
        {
            let rest = va_expr[4..].trim();
            if rest.is_empty() {
                base_address
            } else if let Some(delta_raw) = rest.strip_prefix('+') {
                let delta = parse_u64_arg(delta_raw.trim())?;
                base_address
                    .checked_add(delta)
                    .ok_or_else(|| "virtual address overflow".to_owned())?
            } else if let Some(delta_raw) = rest.strip_prefix('-') {
                let delta = parse_u64_arg(delta_raw.trim())?;
                base_address.checked_sub(delta).ok_or_else(|| {
                    format!("virtual address underflows base address 0x{base_address:X}")
                })?
            } else {
                return Err(format!(
                    "expected @base, @base+<delta>, or @base-<delta>; got '@{va_expr}'"
                ));
            }
        } else {
            parse_u64_arg(va_expr)?
        };
        let off = va.checked_sub(base_address).ok_or_else(|| {
            format!("virtual address 0x{va:X} is below base address 0x{base_address:X}")
        })?;
        let valid = if allow_eof {
            off <= doc_len
        } else {
            off < doc_len
        };
        if !valid {
            return Err(format!(
                "virtual address 0x{va:X} (offset 0x{off:X}) exceeds file size {doc_len} B"
            ));
        }
        Ok(off)
    } else if let Some(rest) = trimmed.strip_prefix('+') {
        let delta = parse_u64_arg(rest.trim())?;
        let off = cursor
            .checked_add(delta)
            .ok_or_else(|| "offset overflow".to_owned())?;
        let valid = if allow_eof {
            off <= doc_len
        } else {
            off < doc_len
        };
        if !valid {
            return Err(format!("offset 0x{off:X} exceeds file size {doc_len} B"));
        }
        Ok(off)
    } else if trimmed.starts_with('-') {
        parse_offset(trimmed, cursor, doc_len)
    } else {
        let off = parse_u64_arg(trimmed)?;
        let valid = if allow_eof {
            off <= doc_len
        } else {
            off < doc_len
        };
        if !valid {
            return Err(format!("offset 0x{off:X} exceeds file size {doc_len} B"));
        }
        Ok(off)
    }
}

fn split_ws_plus_len(trimmed: &str) -> Option<(&str, &str)> {
    for (idx, ch) in trimmed.char_indices() {
        if ch == '+' && idx > 0 && trimmed[..idx].ends_with(char::is_whitespace) {
            let left = trimmed[..idx].trim();
            let after_plus = &trimmed[idx + 1..];
            // Keep `@base + 0x10` as a single VA expression; only split `@base +64`.
            if left.to_ascii_lowercase().starts_with("@base")
                && after_plus.starts_with(char::is_whitespace)
            {
                continue;
            }
            let right = after_plus.trim();
            if !left.is_empty() && !right.is_empty() {
                return Some((left, right));
            }
        }
    }
    None
}

fn run_hex_dump_export_sync(
    snap: &DocumentSnapshot,
    start: u64,
    len: u64,
    opts: HexDumpOptions,
    dest: &Path,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(u64, u64),
) -> Result<u64, String> {
    let mut out =
        nybble_core::document::AtomicFile::create(dest, nybble_core::document::NewFileMode::Shared)
            .map_err(|e| e.to_string())?;
    let exported = len.min(snap.len().saturating_sub(start));
    {
        let mut writer = std::io::BufWriter::with_capacity(64 * 1024, out.as_file_mut());
        write_hex_dump_cancellable(
            snap,
            start,
            exported,
            opts,
            &mut writer,
            cancel,
            &mut on_progress,
        )
        .map_err(|e| e.to_string())?;
        writer.flush().map_err(|e| e.to_string())?;
    }
    out.commit().map_err(|e| e.to_string())?;
    Ok(exported)
}

fn resolve_goto_target(
    raw: &str,
    cursor: u64,
    doc_len: u64,
    base_address: u64,
) -> Result<GoToTarget, String> {
    let trimmed = raw.trim();
    if let Some((left, right)) = trimmed.split_once("..=") {
        if doc_len == 0 {
            return Err("cannot select byte range in an empty file".to_owned());
        }
        let start = resolve_goto_bound(left, cursor, doc_len, base_address, false)?;
        let end = resolve_goto_bound(right, start, doc_len, base_address, false)?;
        if end < start {
            return Err(format!("range end 0x{end:X} precedes start 0x{start:X}"));
        }
        return Ok(GoToTarget::Range {
            start,
            end_inclusive: end,
        });
    }
    if let Some((left, right)) = trimmed.split_once("..") {
        if doc_len == 0 {
            return Err("cannot select byte range in an empty file".to_owned());
        }
        let start = resolve_goto_bound(left, cursor, doc_len, base_address, false)?;
        let end_excl = resolve_goto_bound(right, start, doc_len, base_address, true)?;
        if end_excl <= start {
            return Err(format!(
                "half-open range 0x{start:X}..0x{end_excl:X} is empty"
            ));
        }
        return Ok(GoToTarget::Range {
            start,
            end_inclusive: end_excl - 1,
        });
    }
    if let Some((left, len_str)) = split_ws_plus_len(trimmed) {
        if doc_len == 0 {
            return Err("cannot select byte range in an empty file".to_owned());
        }
        let start = resolve_goto_bound(left, cursor, doc_len, base_address, false)?;
        let len = parse_u64_arg(len_str)?;
        if len == 0 {
            return Err("range length must be > 0".to_owned());
        }
        let end_inclusive = start
            .checked_add(len - 1)
            .filter(|&e| e < doc_len)
            .ok_or_else(|| format!("range 0x{start:X} + {len} exceeds file size {doc_len} B"))?;
        return Ok(GoToTarget::Range {
            start,
            end_inclusive,
        });
    }
    resolve_goto_offset(trimmed, cursor, doc_len, base_address).map(GoToTarget::Offset)
}

#[derive(Default, Clone, Copy)]
struct WindowLayoutFlags {
    has_confirm: bool,
    has_external_banner: bool,
    has_watch_banner: bool,
    has_diff: bool,
    has_tab_bar: bool,
    results_open: bool,
    diff_hunks_open: bool,
}

fn visible_rows_for_window(
    window_height: f32,
    active_bar: ActiveBar,
    font_size: HexFontSize,
    flags: WindowLayoutFlags,
) -> usize {
    let mut overhead = 96.0; // padding + toolbar + status bar
    if flags.has_tab_bar {
        overhead += 32.0;
    }
    match active_bar {
        ActiveBar::None => {}
        ActiveBar::Search | ActiveBar::Transform | ActiveBar::CustomCrc | ActiveBar::Patch => {
            overhead += 74.0;
        }
        ActiveBar::GoTo
        | ActiveBar::SelectRange
        | ActiveBar::Bookmarks
        | ActiveBar::Strings
        | ActiveBar::BaseAddress
        | ActiveBar::FileTools => {
            overhead += 38.0;
        }
    }
    if flags.has_confirm {
        overhead += 38.0;
    }
    if flags.has_external_banner {
        overhead += 38.0;
    }
    if flags.has_watch_banner {
        overhead += 38.0;
    }
    if flags.has_diff {
        overhead += 38.0;
    }
    if flags.results_open {
        overhead += 176.0;
    }
    if flags.diff_hunks_open {
        overhead += 170.0;
    }
    HexGridConfig::rows_for_height_with_font((window_height - overhead).max(180.0), font_size)
}

fn watch_tick_stream_for_ms(
    interval_ms: &u64,
) -> iced::futures::stream::BoxStream<'static, Message> {
    use iced::futures::StreamExt as _;
    let ms = (*interval_ms).clamp(100, 10_000);
    stream::channel(4, async move |mut sender| {
        let (mut tx, mut rx) = iced::futures::channel::mpsc::channel::<()>(2);
        std::thread::spawn(move || {
            loop {
                std::thread::sleep(Duration::from_millis(ms));
                if tx.is_closed() {
                    break;
                }
                let _ = tx.try_send(());
            }
        });
        while rx.next().await.is_some() {
            if sender.send(Message::WatchTick).await.is_err() {
                break;
            }
        }
    })
    .boxed()
}

fn collect_watch_regions(parsed: &ParsedDocument) -> Vec<(u64, u64, String)> {
    let mut regions = Vec::new();
    for root in &parsed.roots {
        if !root.children.is_empty() {
            for child in &root.children {
                if child.length > 0 {
                    regions.push((
                        child.offset,
                        child.offset.saturating_add(child.length),
                        child.name.clone(),
                    ));
                }
            }
        } else if root.length > 0 {
            regions.push((
                root.offset,
                root.offset.saturating_add(root.length),
                root.name.clone(),
            ));
        }
        if regions.len() >= 256 {
            break;
        }
    }
    regions
}

fn compute_watch_delta(
    reload_seq: usize,
    prev_snap: &nybble_core::DocumentSnapshot,
    new_snap: &nybble_core::DocumentSnapshot,
    regions: &[(u64, u64, String)],
    max_watch_delta_bytes: u64,
) -> WatchDeltaSummary {
    let old_len = prev_snap.len();
    let new_len = new_snap.len();
    if old_len.max(new_len) > max_watch_delta_bytes {
        return WatchDeltaSummary {
            reload_seq,
            old_len,
            new_len,
            max_delta_bytes: max_watch_delta_bytes,
            changed_bytes: None,
            hunk_count: 0,
            first_change_offset: None,
            first_change_len: 0,
            top_regions: Vec::new(),
            computing: false,
        };
    }

    let cancel = AtomicBool::new(false);
    let opts = DiffOptions {
        mode: DiffMode::Aligned,
        max_hunks: 4096,
        ..DiffOptions::default()
    };
    match nybble_core::diff_sources(prev_snap, new_snap, opts, &cancel, |_| {}) {
        Ok(res) => {
            let first_change_offset = res.hunks.first().and_then(|h| {
                if new_len == 0 {
                    None
                } else {
                    Some(h.right_offset.min(new_len - 1))
                }
            });
            let first_change_len = res.hunks.first().map(|h| h.right_len.max(1)).unwrap_or(0);

            let mut counts: HashMap<String, u64> = HashMap::new();
            if !regions.is_empty() {
                for h in &res.hunks {
                    let h_start = h.right_offset;
                    let h_len = h.right_len.max(h.left_len).max(1);
                    let h_end = h_start.saturating_add(h_len);
                    for (r_start, r_end, name) in regions {
                        let lo = h_start.max(*r_start);
                        let hi = h_end.min(*r_end);
                        if hi > lo {
                            *counts.entry(name.clone()).or_insert(0) += hi - lo;
                        }
                    }
                }
            }
            let mut top_regions: Vec<(String, u64)> = counts.into_iter().collect();
            top_regions.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            top_regions.truncate(3);

            WatchDeltaSummary {
                reload_seq,
                old_len,
                new_len,
                max_delta_bytes: max_watch_delta_bytes,
                changed_bytes: Some(res.differing_bytes),
                hunk_count: res.hunks.len(),
                first_change_offset,
                first_change_len,
                top_regions,
                computing: false,
            }
        }
        Err(_) => WatchDeltaSummary {
            reload_seq,
            old_len,
            new_len,
            max_delta_bytes: max_watch_delta_bytes,
            changed_bytes: None,
            hunk_count: 0,
            first_change_offset: None,
            first_change_len: 0,
            top_regions: Vec::new(),
            computing: false,
        },
    }
}

fn format_watch_size_delta(old_len: u64, new_len: u64) -> String {
    if new_len == old_len {
        format!("{} B (same size)", new_len)
    } else if new_len > old_len {
        format!("{} -> {} B (+{} B)", old_len, new_len, new_len - old_len)
    } else {
        format!("{} -> {} B (-{} B)", old_len, new_len, old_len - new_len)
    }
}

fn format_watch_delta_brief(delta: &WatchDeltaSummary) -> String {
    let size_part = format_watch_size_delta(delta.old_len, delta.new_len);
    if delta.computing {
        return format!(
            "Watch #{}: {size_part} | computing delta...",
            delta.reload_seq
        );
    }
    let diff_part = match delta.changed_bytes {
        Some(0) if delta.old_len == delta.new_len => {
            "0 B changed (rewritten identically)".to_owned()
        }
        Some(bytes) => format!("{} hunk(s), {bytes} B changed", delta.hunk_count),
        None => format!(
            "byte delta skipped (>{})",
            fmt_bytes_human(delta.max_delta_bytes)
        ),
    };
    let region_part = if delta.top_regions.is_empty() {
        String::new()
    } else {
        let list = delta
            .top_regions
            .iter()
            .map(|(n, b)| format!("{n} ({b}B)"))
            .collect::<Vec<_>>()
            .join(", ");
        format!(" | Regions: {list}")
    };
    format!(
        "Watch #{}: {size_part} | {diff_part}{region_part}",
        delta.reload_seq
    )
}

fn format_watch_delta_status(delta: &WatchDeltaSummary) -> String {
    format!("Auto-reloaded {}", format_watch_delta_brief(delta))
}

fn pick_open_workspace_task() -> Task<Message> {
    Task::perform(
        async {
            rfd::AsyncFileDialog::new()
                .add_filter("Nybble Workspace", &["toml"])
                .pick_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        Message::OpenWorkspacePicked,
    )
}

fn pick_diff_file_task() -> Task<Message> {
    Task::perform(
        async {
            rfd::AsyncFileDialog::new()
                .pick_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        Message::DiffFilePicked,
    )
}

fn pick_export_layout_task(format: LayoutExportFormat) -> Task<Message> {
    Task::perform(
        async move {
            let ext = format.default_extension();
            rfd::AsyncFileDialog::new()
                .add_filter(format.display_name(), &[ext])
                .set_file_name(format!("layout.{ext}"))
                .save_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        move |p| Message::ExportLayoutPicked(format, p),
    )
}

fn pick_export_patch_task(format: PatchFormat) -> Task<Message> {
    Task::perform(
        async move {
            let ext = format.extension();
            rfd::AsyncFileDialog::new()
                .add_filter(format.friendly_name(), &[ext])
                .set_file_name(format!("patch.{ext}"))
                .save_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        move |p| Message::ExportPatchPicked(format, p),
    )
}

fn pick_import_patch_task() -> Task<Message> {
    Task::perform(
        async {
            rfd::AsyncFileDialog::new()
                .add_filter(
                    "Patch Files (.bps, .ips, .hexpatch)",
                    &["bps", "ips", "hexpatch", "patch", "diff"],
                )
                .pick_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        Message::ImportPatchPicked,
    )
}

fn pick_open_file_task() -> Task<Message> {
    Task::perform(
        async {
            rfd::AsyncFileDialog::new()
                .pick_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        Message::OpenDialogPicked,
    )
}

fn pick_new_tab_file_task() -> Task<Message> {
    Task::perform(
        async {
            rfd::AsyncFileDialog::new()
                .pick_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        Message::NewTabDialogPicked,
    )
}

fn pick_save_file_task() -> Task<Message> {
    Task::perform(
        async {
            rfd::AsyncFileDialog::new()
                .save_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        Message::SaveAsDialogPicked,
    )
}

fn pick_schema_file_task() -> Task<Message> {
    Task::perform(
        async {
            rfd::AsyncFileDialog::new()
                .add_filter("Nybble Schema (TOML)", &["toml"])
                .pick_file()
                .await
                .map(|f| f.path().to_path_buf())
        },
        Message::SchemaDialogPicked,
    )
}

fn inspector_line<'a>(label: &'a str, val: &str) -> Element<'a, Message> {
    row![
        text(label).size(12).width(Length::Fixed(64.0)),
        text(val.to_owned()).size(12),
    ]
    .spacing(6)
    .into()
}

fn with_tooltip<'a>(
    mode: ThemeMode,
    content: impl Into<Element<'a, Message>>,
    tip: impl iced::widget::text::IntoFragment<'a>,
    position: tooltip::Position,
) -> Element<'a, Message> {
    tooltip(
        content,
        container(text(tip).size(11))
            .padding([5, 8])
            .max_width(300.0)
            .style(move |_| theme::menu_popover(mode)),
        position,
    )
    .gap(4.0)
    .into()
}

fn menu_item<'a>(
    mode: ThemeMode,
    label: impl Into<String>,
    shortcut: Option<String>,
    checked: bool,
    on_press: Option<Message>,
) -> Element<'a, Message> {
    let label_str: String = label.into();
    let prefix = if checked { "* " } else { "  " };
    let mut r = row![text(format!("{prefix}{label_str}")).size(12)].align_y(Alignment::Center);
    if let Some(sc) = shortcut {
        r = r
            .push(Space::new().width(Length::Fill))
            .push(text(sc).size(11).color(theme::muted_text_color(mode)));
    }
    let mut btn = button(r)
        .width(Length::Fill)
        .padding([4, 8])
        .style(move |_, s| theme::menu_item_button(mode, s));
    if let Some(msg) = on_press {
        btn = btn.on_press(Message::MenuInvoke(Box::new(msg)));
    }
    btn.into()
}

fn menu_divider<'a>(mode: ThemeMode) -> Element<'a, Message> {
    container(rule::horizontal(1).style(move |_| theme::divider_rule(mode)))
        .padding([3, 4])
        .into()
}

fn shortcut_label(key: &str) -> String {
    if cfg!(target_os = "macos") {
        format!("Cmd+{key}")
    } else {
        format!("Ctrl+{key}")
    }
}

fn editable_inspector_row<'a>(
    mode: ThemeMode,
    field: InspectorField,
    display_val: String,
    edit_seed: Option<String>,
    writable: bool,
    editing: Option<&'a (InspectorField, String)>,
) -> Element<'a, Message> {
    editable_inspector_row_with_follow(mode, field, display_val, edit_seed, writable, editing, None)
}

fn editable_inspector_row_with_follow<'a>(
    mode: ThemeMode,
    field: InspectorField,
    display_val: String,
    edit_seed: Option<String>,
    writable: bool,
    editing: Option<&'a (InspectorField, String)>,
    follow: Option<(u64, Message)>,
) -> Element<'a, Message> {
    if let Some((active_field, cur_input)) = editing
        && *active_field == field
    {
        return row![
            text(field.label()).size(12).width(Length::Fixed(64.0)),
            text_input("", cur_input)
                .id(Id::new(INSPECTOR_INPUT_ID))
                .on_input(Message::InspectorInputChanged)
                .on_submit(Message::CommitInspectorEdit)
                .width(Length::Fill)
                .size(12),
            button(text("Apply").size(10))
                .padding([1, 5])
                .style(move |_, s| theme::accent_button(mode, s))
                .on_press(Message::CommitInspectorEdit),
            button(text("x").size(10))
                .padding([1, 5])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(Message::CancelInspectorEdit),
        ]
        .spacing(4)
        .align_y(Alignment::Center)
        .into();
    }

    let mut val_btn = button(text(display_val).size(12))
        .padding([1, 4])
        .width(Length::Fill)
        .style(move |_, s| theme::subtle_button(mode, false, s));
    if writable && let Some(seed) = edit_seed {
        val_btn = val_btn.on_press(Message::BeginInspectorEdit(field, seed));
    }

    let mut r = row![
        text(field.label()).size(12).width(Length::Fixed(64.0)),
        val_btn,
    ]
    .spacing(6)
    .align_y(Alignment::Center);

    if let Some((target, msg)) = follow {
        r = r.push(with_tooltip(
            mode,
            button(text("->").size(10))
                .padding([1, 5])
                .style(move |_, s| theme::pill_button(mode, false, s))
                .on_press(msg),
            format!("Follow pointer to 0x{target:X}"),
            tooltip::Position::Left,
        ));
    }
    r.into()
}

fn inspector_bits_row<'a>(
    mode: ThemeMode,
    byte_val: Option<u8>,
    writable: bool,
) -> Element<'a, Message> {
    let mut bits_row = row![text("Bits").size(12).width(Length::Fixed(64.0))]
        .spacing(2)
        .align_y(Alignment::Center);
    match byte_val {
        Some(b) => {
            for bit in (0u8..8).rev() {
                let set = ((b >> bit) & 1) != 0;
                let mut btn = button(text(if set { "1" } else { "0" }).size(11))
                    .padding([1, 4])
                    .style(move |_, s| theme::pill_button(mode, set, s));
                if writable {
                    btn = btn.on_press(Message::ToggleInspectorBit(bit));
                }
                bits_row = bits_row.push(btn);
            }
        }
        None => {
            bits_row = bits_row.push(text("-").size(12));
        }
    }
    bits_row.into()
}

fn rgb_inspector_row<'a>(
    mode: ThemeMode,
    rgb: Option<[u8; 3]>,
    writable: bool,
    editing: Option<&'a (InspectorField, String)>,
) -> Element<'a, Message> {
    let formatted = rgb.map(|[r, g, b]| format!("#{r:02X}{g:02X}{b:02X}"));
    let display = formatted.clone().unwrap_or_else(|| "-".to_owned());
    let swatch = rgb.map(|[r, g, b]| Color::from_rgb8(r, g, b));
    color_inspector_row(
        mode,
        InspectorField::Rgb8,
        display,
        formatted,
        swatch,
        writable,
        editing,
    )
}

fn rgba_inspector_row<'a>(
    mode: ThemeMode,
    rgba: Option<[u8; 4]>,
    writable: bool,
    editing: Option<&'a (InspectorField, String)>,
) -> Element<'a, Message> {
    let formatted = rgba.map(|[r, g, b, a]| format!("#{r:02X}{g:02X}{b:02X}{a:02X}"));
    let display = formatted.clone().unwrap_or_else(|| "-".to_owned());
    let swatch = rgba.map(|[r, g, b, a]| Color::from_rgba8(r, g, b, f32::from(a) / 255.0));
    color_inspector_row(
        mode,
        InspectorField::Rgba8,
        display,
        formatted,
        swatch,
        writable,
        editing,
    )
}

fn color_inspector_row<'a>(
    mode: ThemeMode,
    field: InspectorField,
    display: String,
    seed: Option<String>,
    swatch_color: Option<Color>,
    writable: bool,
    editing: Option<&'a (InspectorField, String)>,
) -> Element<'a, Message> {
    let inner = editable_inspector_row(mode, field, display, seed, writable, editing);
    if let Some(color) = swatch_color {
        let swatch = container(Space::new())
            .width(Length::Fixed(12.0))
            .height(Length::Fixed(12.0))
            .style(move |_| iced::widget::container::Style {
                background: Some(Background::Color(color)),
                border: Border {
                    color: theme::muted_text_color(mode),
                    width: 1.0,
                    radius: 2.0.into(),
                },
                ..Default::default()
            });
        row![inner, swatch]
            .spacing(4)
            .align_y(Alignment::Center)
            .into()
    } else {
        inner
    }
}

fn digest_copy_row<'a>(
    mode: ThemeMode,
    label: &'a str,
    display_val: String,
    kind: DigestKind,
) -> Element<'a, Message> {
    row![
        text(label).size(12).width(Length::Fixed(64.0)),
        text(display_val).size(11),
        Space::new().width(Length::Fill),
        button(text("Copy").size(10))
            .padding([1, 5])
            .style(move |_, s| theme::pill_button(mode, false, s))
            .on_press(Message::CopyDigest(kind)),
    ]
    .spacing(4)
    .align_y(Alignment::Center)
    .into()
}

fn parse_u64_expr(raw: &str) -> Result<u64, String> {
    let clean: String = raw.trim().chars().filter(|&c| c != '_').collect();
    if clean.is_empty() {
        return Err("empty integer value".to_owned());
    }
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).map_err(|e| format!("invalid hex integer: {e}"))
    } else {
        clean
            .parse::<u64>()
            .map_err(|e| format!("invalid unsigned integer: {e}"))
    }
}

fn parse_u8_expr(raw: &str) -> Result<u8, String> {
    let v = parse_u64_expr(raw)?;
    u8::try_from(v).map_err(|e| format!("byte value out of range 0..=255: {e}"))
}

fn fmt_f32_display(v: f32) -> String {
    if v != 0.0 && (v.abs() < 1e-4 || v.abs() >= 1e7) {
        format!("{v:e}")
    } else {
        format!("{v:.6}")
    }
}

fn fmt_f64_display(v: f64) -> String {
    if v != 0.0 && (v.abs() < 1e-4 || v.abs() >= 1e7) {
        format!("{v:e}")
    } else {
        format!("{v:.8}")
    }
}

fn fmt_opt<T: std::fmt::Display>(val: Option<T>) -> String {
    val.map(|v| v.to_string()).unwrap_or_else(|| "-".to_owned())
}

fn fmt_bytes_human(bytes: u64) -> String {
    const KIB: f64 = 1024.0;
    const MIB: f64 = KIB * 1024.0;
    const GIB: f64 = MIB * 1024.0;
    let b = bytes as f64;
    if b >= GIB {
        format!("{:.2} GiB", b / GIB)
    } else if b >= MIB {
        format!("{:.1} MiB", b / MIB)
    } else if b >= KIB {
        format!("{:.1} KiB", b / KIB)
    } else {
        format!("{bytes} B")
    }
}

fn demo_png_bytes() -> Vec<u8> {
    let mut out = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    let mut push_chunk = |tag: &[u8; 4], data: &[u8]| {
        out.extend_from_slice(&(data.len() as u32).to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(data);
        out.extend_from_slice(&0xA1B2_C3D4u32.to_be_bytes());
    };
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&1280u32.to_be_bytes());
    ihdr.extend_from_slice(&720u32.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    push_chunk(b"IHDR", &ihdr);
    push_chunk(
        b"tEXt",
        b"Software\0Nybble Hex Editor (CPU tiny-skia + Noto Sans Mono)",
    );
    push_chunk(b"IDAT", b"Sample PNG payload bytes for quick inspection...");
    push_chunk(b"IEND", &[]);
    out
}

#[cfg(test)]
mod tests {
    use iced::keyboard::{self, Key, Location, Modifiers, key::Named};
    use iced::window;
    use nybble_core::{ByteSource, EditMode, Endianness, InspectorField};
    use tempfile::tempdir;

    use super::{LaunchConfig, Message, NybbleApp, demo_png_bytes, parse_document_for_state};
    use crate::config::user_schemas_dir;
    use crate::hex_grid::ActivePane;
    use crate::theme::ThemeMode;

    thread_local! {
        /// Direction and offset of the last search (see `NybbleApp::start_search_from`).
        pub(super) static SEARCH_START: std::cell::Cell<Option<(super::SearchDirection, u64)>> =
            const { std::cell::Cell::new(None) };
    }

    fn test_app() -> NybbleApp {
        let (app, _) = NybbleApp::boot(LaunchConfig {
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        app
    }

    fn key_press(key: Key, modifiers: Modifiers) -> Message {
        Message::KeyboardEvent(keyboard::Event::KeyPressed {
            key: key.clone(),
            modified_key: key,
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::ArrowRight),
            location: Location::Standard,
            modifiers,
            text: None,
            repeat: false,
        })
    }

    #[test]
    fn offset_base_persists_across_bytes_per_row_and_scale_changes() {
        let mut app = test_app();
        assert!(!app.grid_config.decimal_offsets);
        let _ = app.update(Message::SetOffsetBase(true));
        assert!(app.grid_config.decimal_offsets);

        let _ = app.update(Message::SetBytesPerRow(32));
        assert!(app.grid_config.decimal_offsets);
        assert_eq!(app.grid_config.bytes_per_row, 32);

        let _ = app.update(Message::ScaleFactorChanged(2.0));
        assert!(app.grid_config.decimal_offsets);
        assert_eq!(app.grid_config.render_scale, 2);
    }

    #[test]
    fn shift_selection_and_insert_delete_undo_roundtrips() {
        let mut app = test_app();
        let orig_len = app.doc.len();
        let orig_head = app.doc.read_vec(0, 8).unwrap();

        let _ = app.update(Message::ToggleEditMode);
        assert_eq!(app.edit_mode, EditMode::Insert);

        // Select bytes 0..=3 via Shift+ArrowRight 3 times
        for _ in 0..3 {
            let _ = app.update(key_press(Key::Named(Named::ArrowRight), Modifiers::SHIFT));
        }
        assert_eq!(app.selection, Some((0, 3)));

        let _ = app.update(key_press(Key::Named(Named::Delete), Modifiers::empty()));
        assert_eq!(app.doc.len(), orig_len - 4);
        assert_eq!(app.cursor, 0);
        assert_eq!(app.selection, None);

        let _ = app.update(Message::Undo);
        assert_eq!(app.doc.len(), orig_len);
        assert_eq!(app.doc.read_vec(0, 8).unwrap(), orig_head);
    }

    #[test]
    fn clipboard_paste_works_for_hex_and_ascii_panes() {
        let mut app = test_app();
        let _ = app.update(Message::ClipboardPaste(Some(
            "{ 0xDE, 0xAD, 0xBE, 0xEF }".to_owned(),
        )));
        assert_eq!(app.doc.read_vec(0, 4).unwrap(), [0xDE, 0xAD, 0xBE, 0xEF]);
        assert_eq!(app.cursor, 4);

        app.active_pane = ActivePane::Ascii;
        let _ = app.update(Message::ClipboardPaste(Some("NYB".to_owned())));
        assert_eq!(app.doc.read_vec(4, 3).unwrap(), b"NYB");
        assert_eq!(app.cursor, 7);
    }

    #[test]
    fn close_requested_dirty_guard_and_save_as_cancel_clears_pending_action() {
        let mut app = test_app();
        let _ = app.update(Message::ClipboardPaste(Some("AA".to_owned())));
        assert!(app.doc.is_dirty());

        let win_id = window::Id::unique();
        let _ = app.update(Message::WindowEvent(win_id, window::Event::CloseRequested));
        assert!(app.pending_confirm.is_some());

        let _ = app.update(Message::ConfirmSaveAndContinue);
        assert!(app.pending_confirm.is_none());
        assert!(app.after_save_action.is_some());

        // Cancelling Save As must clear after_save_action so it never leaks to a later save
        let _ = app.update(Message::SaveAsDialogPicked(None));
        assert!(app.after_save_action.is_none());
    }

    #[test]
    fn file_dropped_loads_file_and_resets_state() {
        let mut app = test_app();
        app.cursor = 12;

        let dir = tempdir().unwrap();
        let file_path = dir.path().join("dropped.png");
        std::fs::write(&file_path, demo_png_bytes()).unwrap();

        let _ = app.update(Message::WindowEvent(
            window::Id::unique(),
            window::Event::FileDropped(file_path.clone()),
        ));
        assert_eq!(app.doc.path(), Some(file_path.as_path()));
        assert_eq!(app.cursor, 0);
        assert!(!app.doc.is_dirty());
    }

    #[test]
    fn hover_updates_hovered_offset_without_moving_cursor() {
        let mut app = test_app();
        app.cursor = 2;
        let hx = (10 + app.grid_config.hex_byte_col(5) * app.grid_config.cell_w + 2) as f32;
        let hy = (6 + 20 + 4) as f32;
        let _ = app.update(Message::GridHovered(Some(iced::Point::new(hx, hy))));
        assert_eq!(app.hovered_offset, Some(5));
        assert_eq!(app.cursor, 2);

        let _ = app.update(Message::GridHovered(None));
        assert_eq!(app.hovered_offset, None);
    }

    #[test]
    fn cli_schema_loads_and_parses_custom_qoi_file() {
        let dir = tempdir().unwrap();
        let qoi_path = dir.path().join("sample.qoi");
        let mut qoi = b"qoif".to_vec();
        qoi.extend_from_slice(&64u32.to_be_bytes());
        qoi.extend_from_slice(&64u32.to_be_bytes());
        qoi.push(4);
        qoi.push(0);
        qoi.extend_from_slice(&[0xFE, 1, 2, 3, 255]);
        qoi.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
        std::fs::write(&qoi_path, qoi).unwrap();

        let schema_path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas/qoi.toml");

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![qoi_path],
            read_only: true,
            bytes_per_row: Some(16),
            schema: Some(schema_path),
            ..LaunchConfig::default()
        });

        let parsed = parse_document_for_state(
            &app.doc,
            app.explicit_format,
            app.explicit_schema.as_deref(),
            &app.schema_registry,
        );
        let _ = app.update(Message::ParsedCompleted(app.parse_gen, parsed));
        assert_eq!(app.parsed.format_label, "QOI Image");
        assert!(app.parsed.format_path_at(12).unwrap().contains("RGBA (4)"));
    }

    #[test]
    fn hover_refreshes_on_scroll_and_clears_on_press() {
        let dir = tempdir().unwrap();
        let file_path = dir.path().join("scrollable.bin");
        std::fs::write(&file_path, vec![0xABu8; 1024]).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file_path],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let hx = (10 + app.grid_config.hex_byte_col(3) * app.grid_config.cell_w + 2) as f32;
        let hy = (6 + 20 + 4) as f32;
        let pt = iced::Point::new(hx, hy);

        let _ = app.update(Message::GridHovered(Some(pt)));
        assert_eq!(app.hovered_offset, Some(3));

        let _ = app.update(Message::GridScrolled(-1.0));
        assert_eq!(app.top_row, 1);
        assert_eq!(app.hovered_offset, Some(19));

        let _ = app.update(Message::GridPressed(pt));
        assert_eq!(app.hovered_offset, None);
    }

    #[test]
    fn explicit_schema_overrides_builtin_and_auto_restores_png() {
        let mut app = test_app();
        let dir = tempdir().unwrap();
        let schema_path = dir.path().join("custom_hdr.toml");
        std::fs::write(
            &schema_path,
            r#"
name = "Custom Wrapper"
id = "custom-wrapper"
endian = "big"

[[fields]]
name = "FirstFour"
kind = "u32"
color = "signature"
"#,
        )
        .unwrap();

        let _ = app.update(Message::SchemaDialogPicked(Some(schema_path)));
        let parsed_custom = parse_document_for_state(
            &app.doc,
            app.explicit_format,
            app.explicit_schema.as_deref(),
            &app.schema_registry,
        );
        let _ = app.update(Message::ParsedCompleted(app.parse_gen, parsed_custom));
        assert_eq!(app.parsed.format_label, "Custom Wrapper");

        let _ = app.update(Message::ClearExplicitSchema);
        assert!(app.explicit_schema.is_none());
        let parsed_auto = parse_document_for_state(
            &app.doc,
            app.explicit_format,
            app.explicit_schema.as_deref(),
            &app.schema_registry,
        );
        let _ = app.update(Message::ParsedCompleted(app.parse_gen, parsed_auto));
        assert_eq!(app.parsed.format_label, "PNG");
    }

    #[test]
    fn diff_session_sync_scroll_and_hunk_navigation() {
        let dir = tempdir().unwrap();
        let left_path = dir.path().join("left.bin");
        let right_path = dir.path().join("right.bin");

        let left = vec![0xAAu8; 1024];
        let mut right = vec![0xAAu8; 1024];
        right[16] = 0xBB;
        right[256] = 0xCC;
        right[257] = 0xDD;
        std::fs::write(&left_path, &left).unwrap();
        std::fs::write(&right_path, &right).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![left_path],
            bytes_per_row: Some(16),
            diff: Some(right_path),
            ..LaunchConfig::default()
        });
        assert!(app.diff.is_some());

        let diff_res = nybble_core::diff_sources(
            &app.doc.snapshot(),
            &app.diff.as_ref().unwrap().right_doc.snapshot(),
            nybble_core::DiffOptions::default(),
            &std::sync::atomic::AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        let diff_generation = app.diff.as_ref().unwrap().diff_gen;
        let _ = app.update(Message::DiffCompleted {
            generation: diff_generation,
            result: Ok(diff_res),
        });

        let _ = app.update(Message::DiffNextHunk);
        assert_eq!(app.cursor, 16);
        assert_eq!(app.diff.as_ref().unwrap().right_cursor, 16);
        assert_eq!(app.selection, Some((16, 16)));

        let _ = app.update(Message::DiffNextHunk);
        assert_eq!(app.cursor, 256);
        assert_eq!(app.selection, Some((256, 257)));
        assert_eq!(app.diff.as_ref().unwrap().right_selection, Some((256, 257)));

        let _ = app.update(Message::DiffPrevHunk);
        assert_eq!(app.cursor, 16);

        let _ = app.update(Message::GridScrolled(-2.0));
        assert_eq!(app.top_row, 2);
        assert_eq!(app.diff.as_ref().unwrap().right_top_row, 2);

        let _ = app.update(Message::CloseDiff);
        assert!(app.diff.is_none());
    }

    #[test]
    fn unsaved_edits_patch_export_and_undoable_import() {
        let dir = tempdir().unwrap();
        let base_path = dir.path().join("base.bin");
        let original = b"Hello World Binary Header!".to_vec();
        std::fs::write(&base_path, &original).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![base_path],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });

        // Edit document and export BPS, IPS, UnifiedHex from unsaved edits
        app.cursor = 6;
        app.active_pane = ActivePane::Ascii;
        let _ = app.update(Message::ClipboardPaste(Some("Nybbl".to_owned())));
        let expected = app.doc.read_vec(0, app.doc.len() as usize).unwrap();
        assert_ne!(expected, original);

        let _ = app.update(Message::OpenUnsavedDiff);
        assert!(app.diff.as_ref().unwrap().is_unsaved_diff);
        let _ = app.update(Message::CloseDiff);

        for fmt in [
            nybble_core::PatchFormat::Ips,
            nybble_core::PatchFormat::Bps,
            nybble_core::PatchFormat::UnifiedHex,
        ] {
            let patch_bytes = nybble_core::export_patch(
                &app.doc.original_snapshot(),
                &app.doc.snapshot(),
                fmt,
                &std::sync::atomic::AtomicBool::new(false),
            )
            .unwrap();
            let patch_file = dir.path().join(format!("test.{}", fmt.extension()));
            std::fs::write(&patch_file, &patch_bytes).unwrap();

            // Revert edit, then import patch and verify Undo restores original
            let _ = app.update(Message::Undo);
            assert_eq!(
                app.doc.read_vec(0, app.doc.len() as usize).unwrap(),
                original
            );
            let _ = app.update(Message::ImportPatchPicked(Some(patch_file)));
            assert_eq!(
                app.doc.read_vec(0, app.doc.len() as usize).unwrap(),
                expected
            );
            let _ = app.update(Message::Undo);
            assert_eq!(
                app.doc.read_vec(0, app.doc.len() as usize).unwrap(),
                original
            );
            let _ = app.update(Message::Redo);
        }
    }

    #[test]
    fn diff_hunk_at_offset_zero_is_not_skipped_and_close_clears_progress() {
        let dir = tempdir().unwrap();
        let left_path = dir.path().join("left0.bin");
        let right_path = dir.path().join("right0.bin");

        let left = vec![0xAAu8; 64];
        let mut right = vec![0xAAu8; 64];
        right[0] = 0x11;
        right[32] = 0x22;
        std::fs::write(&left_path, &left).unwrap();
        std::fs::write(&right_path, &right).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![left_path],
            bytes_per_row: Some(16),
            diff: Some(right_path),
            ..LaunchConfig::default()
        });
        let diff_gen = app.diff.as_ref().unwrap().diff_gen;
        let _ = app.update(Message::DiffProgressUpdate {
            generation: diff_gen,
            scanned: 32,
            total: 64,
            hunks: 2,
        });
        assert!(app.active_progress.is_some());

        let diff_res = nybble_core::diff_sources(
            &app.doc.snapshot(),
            &app.diff.as_ref().unwrap().right_doc.snapshot(),
            nybble_core::DiffOptions::default(),
            &std::sync::atomic::AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        let _ = app.update(Message::DiffCompleted {
            generation: diff_gen,
            result: Ok(diff_res),
        });
        assert!(app.active_progress.is_none());

        // First DiffNextHunk at cursor 0 must land on hunk at offset 0 (not skip to 32)
        let _ = app.update(Message::DiffNextHunk);
        assert_eq!(app.cursor, 0);
        let _ = app.update(Message::DiffNextHunk);
        assert_eq!(app.cursor, 32);

        // CloseDiff while a diff progress indicator is visible must clear it cleanly
        let _ = app.update(Message::DiffProgressUpdate {
            generation: diff_gen,
            scanned: 16,
            total: 64,
            hunks: 1,
        });
        let _ = app.update(Message::CloseDiff);
        assert!(app.active_progress.is_none());
        assert!(app.diff.is_none());
    }

    #[test]
    fn open_unsaved_diff_uses_original_document_and_load_restores_layout() {
        let dir = tempdir().unwrap();
        let base_path = dir.path().join("unsaved.bin");
        let other_path = dir.path().join("other.bin");
        std::fs::write(&base_path, vec![0x10u8; 256]).unwrap();
        std::fs::write(&other_path, vec![0x20u8; 256]).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![base_path],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let rows_without_diff = app.grid_config.visible_rows;

        app.cursor = 4;
        let _ = app.update(Message::ClipboardPaste(Some("FF".to_owned())));
        let _ = app.update(Message::OpenUnsavedDiff);
        assert!(app.diff.as_ref().unwrap().is_unsaved_diff);
        assert!(app.diff.as_ref().unwrap().right_doc.read_only());
        assert_eq!(
            app.diff.as_ref().unwrap().right_doc.read_vec(4, 1).unwrap(),
            vec![0x10]
        );
        assert!(app.grid_config.visible_rows <= rows_without_diff);

        // Opening a new file clears diff and restores visible rows
        let _ = app.update(Message::OpenDialogPicked(Some(other_path)));
        assert!(app.diff.is_none());
        assert_eq!(app.grid_config.visible_rows, rows_without_diff);
    }

    #[test]
    fn theme_cycling_and_config_persistence_with_user_schema_autoload_and_reload() {
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let schemas_dir = user_schemas_dir(&cfg_dir);
        std::fs::create_dir_all(&schemas_dir).unwrap();

        let schema_file = schemas_dir.join("magic_test.toml");
        std::fs::write(
            &schema_file,
            r#"
name = "Magic V1"
id = "magic-v1"
endian = "little"

[magic]
offset = 0
hex = "4D 41 47 31"

[[fields]]
name = "Tag"
kind = "ascii"
len = 4
color = "signature"
"#,
        )
        .unwrap();

        let data_file = dir.path().join("sample.bin");
        std::fs::write(&data_file, b"MAG1\x01\x02\x03\x04").unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![data_file.clone()],
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        assert_eq!(app.theme_mode, ThemeMode::Dark);
        let parsed = parse_document_for_state(&app.doc, None, None, &app.schema_registry);
        let _ = app.update(Message::ParsedCompleted(app.parse_gen, parsed));
        assert_eq!(app.parsed.format_label, "Magic V1");

        // Set theme & change layout/endianness; verify persistence in new boot
        let _ = app.update(Message::SetTheme(ThemeMode::Light));
        assert_eq!(app.theme_mode, ThemeMode::Light);
        let _ = app.update(Message::SetBytesPerRow(32));
        let _ = app.update(Message::SetOffsetBase(true));
        let _ = app.update(Message::ToggleEndianness);

        // Update user schema on disk and reload cleanly
        std::fs::write(
            &schema_file,
            r#"
name = "Magic V2"
id = "magic-v1"
endian = "little"

[magic]
offset = 0
hex = "4D 41 47 31"

[[fields]]
name = "Tag"
kind = "ascii"
len = 4
color = "signature"
"#,
        )
        .unwrap();
        let _ = app.update(Message::ReloadSchemas);
        let reloaded = parse_document_for_state(&app.doc, None, None, &app.schema_registry);
        let _ = app.update(Message::ParsedCompleted(app.parse_gen, reloaded));
        assert_eq!(app.parsed.format_label, "Magic V2");

        let (app2, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir),
            ..LaunchConfig::default()
        });
        assert_eq!(app2.theme_mode, ThemeMode::Light);
        assert_eq!(app2.grid_config.bytes_per_row, 32);
        assert!(app2.grid_config.decimal_offsets);
        assert_eq!(app2.endianness, Endianness::Big);
        assert_eq!(app2.config.recent_files, vec![data_file]);
    }

    #[test]
    fn editable_data_inspector_overwrites_bytes_with_single_undo() {
        let mut app = test_app();
        app.cursor = 8;
        let orig = app.doc.read_vec(8, 4).unwrap();

        let _ = app.update(Message::BeginInspectorEdit(
            InspectorField::U32,
            "0".to_owned(),
        ));
        let _ = app.update(Message::InspectorInputChanged("0x11223344".to_owned()));
        let _ = app.update(Message::CommitInspectorEdit);

        assert!(app.inspector_edit.is_none());
        assert_eq!(
            app.doc.read_vec(8, 4).unwrap(),
            0x1122_3344u32.to_le_bytes()
        );
        assert!(!app.doc.dirty_ranges_in(8, 12).is_empty());

        let _ = app.update(Message::Undo);
        assert_eq!(app.doc.read_vec(8, 4).unwrap(), orig);
        assert!(app.doc.dirty_ranges_in(8, 12).is_empty());
    }

    #[test]
    fn wildcard_search_replace_and_replace_all_single_undo() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("wildcard_replace.bin");
        std::fs::write(
            &path,
            [
                0x89, 0x10, 0x4E, 0x47, 0x00, 0x89, 0x22, 0x4E, 0x47, 0x00, 0x89, 0x33, 0x4E, 0x47,
            ],
        )
        .unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });

        // Search wildcard match starting from offset 0 -> lands at offset 5 after Next from cur 0,
        // or test direct ReplaceAll matches at 0, 5, 10
        let _ = app.update(Message::SearchInputChanged("89 ?? 4E 47".to_owned()));
        let _ = app.update(Message::ReplaceInputChanged("AA BB CC DD".to_owned()));

        // Jump to offset 0, select 0..=3, and ReplaceCurrent
        app.jump_to(0, Some((0, 3)));
        let _ = app.update(Message::ReplaceCurrent);
        assert_eq!(app.doc.read_vec(0, 4).unwrap(), [0xAA, 0xBB, 0xCC, 0xDD]);

        // Now ReplaceAll remaining matches (5 and 10)
        let _ = app.update(Message::ReplaceInputChanged("DE AD".to_owned()));
        finish_replace_all(&mut app, 2);
        assert_eq!(
            app.doc.read_vec(0, 32).unwrap(),
            vec![0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0xDE, 0xAD, 0x00, 0xDE, 0xAD]
        );

        // Single undo reverts both 5 and 10 together!
        let _ = app.update(Message::Undo);
        assert_eq!(
            app.doc.read_vec(0, 32).unwrap(),
            vec![
                0xAA, 0xBB, 0xCC, 0xDD, 0x00, 0x89, 0x22, 0x4E, 0x47, 0x00, 0x89, 0x33, 0x4E, 0x47
            ]
        );
    }

    #[test]
    fn selection_stats_and_bookmarks_jump_and_remove() {
        let mut app = test_app();
        // Drag-extend selection across bytes 0..=7 (PNG magic)
        for _ in 0..7 {
            let _ = app.update(key_press(Key::Named(Named::ArrowRight), Modifiers::SHIFT));
        }
        assert_eq!(app.selection, Some((0, 7)));
        let (_, s, l, stats) = app.selection_stats.as_ref().expect("selection stats");
        assert_eq!((*s, *l), (0, 8));
        assert_eq!(
            stats.crc32,
            nybble_core::crc32_bytes(&demo_png_bytes()[..8])
        );
        assert_eq!(
            stats.sha256,
            nybble_core::sha256_bytes(&demo_png_bytes()[..8])
        );

        // Add range bookmark for 0..=7, jump away, jump back (restoring selection), then remove
        let _ = app.update(Message::BookmarkInputChanged("HeaderEnd".to_owned()));
        let _ = app.update(Message::AddBookmark);
        assert_eq!(app.bookmarks.len(), 1);
        assert_eq!(app.bookmarks[0].offset, 0);
        assert_eq!(app.bookmarks[0].length, 8);

        let _ = app.update(Message::GoToInputChanged("0x10".to_owned()));
        let _ = app.update(Message::SubmitGoTo);
        assert_eq!(app.cursor, 16);

        let _ = app.update(Message::JumpBookmark(0));
        assert_eq!(app.cursor, 0);
        assert_eq!(app.selection, Some((0, 7)));

        let _ = app.update(Message::RemoveBookmark(0));
        assert!(app.bookmarks.is_empty());
    }

    #[test]
    fn external_modification_focus_banner_keep_and_reload() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("watch.bin");
        std::fs::write(&path, b"VERSION_1").unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let win = window::Id::unique();
        let _ = app.update(Message::WindowEvent(win, window::Event::Focused));
        assert!(!app.external_change_detected);

        // Atomic replace on disk while focused away
        let tmp = dir.path().join("watch.bin.tmp");
        std::fs::write(&tmp, b"VERSION_2_LONGER").unwrap();
        std::fs::rename(&tmp, &path).unwrap();

        let _ = app.update(Message::WindowEvent(win, window::Event::Focused));
        assert!(app.external_change_detected);

        // Keep suppresses prompt until another change arrives
        let _ = app.update(Message::KeepExternalFile);
        assert!(!app.external_change_detected);
        assert_eq!(app.doc.read_vec(0, 16).unwrap(), b"VERSION_1");

        // Second change triggers prompt again, then Reload picks up new contents
        std::fs::write(&path, b"VERSION_3_FINAL").unwrap();
        let _ = app.update(Message::WindowEvent(win, window::Event::Focused));
        assert!(app.external_change_detected);

        let _ = app.update(Message::ReloadExternalFile);
        assert!(!app.external_change_detected);
        assert_eq!(app.doc.read_vec(0, 32).unwrap(), b"VERSION_3_FINAL");
    }

    #[test]
    fn save_completion_after_undo_and_new_edit_keeps_newer_edits() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("race.bin");
        std::fs::write(&path, vec![0u8; 64]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });

        app.doc.insert(0, b"I").unwrap();
        let _ = app.update(Message::Save);
        assert!(
            app.active_progress
                .as_ref()
                .is_some_and(|p| p.label == "Saving")
        );
        let generation = app.op_gen;
        let saved_epoch = app.doc.edit_epoch();
        let snap = app.doc.snapshot();

        // Undo plus a different edit while the save runs reuses the saved revision number.
        let _ = app.update(Message::Undo);
        app.doc.overwrite(10, b"NEW").unwrap();

        snap.write_atomic_to_path(&path, &std::sync::atomic::AtomicBool::new(false), |_| {})
            .unwrap();
        let _ = app.update(Message::SaveCompleted {
            generation,
            path: path.clone(),
            saved_epoch,
            result: Ok(()),
        });

        assert!(app.doc.is_dirty());
        assert_eq!(app.doc.read_vec(9, 5).unwrap(), b"\0NEW\0");
        assert!(app.status_message.contains("newer edits remain unsaved"));
    }

    #[test]
    fn discarding_tabs_left_dirty_by_a_stale_save_lets_the_window_close() {
        let dir = tempdir().unwrap();
        let file_a = dir.path().join("alpha.bin");
        let file_b = dir.path().join("beta.bin");
        std::fs::write(&file_a, vec![0u8; 64]).unwrap();
        std::fs::write(&file_b, b"BETA").unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file_a.clone(), file_b.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let _ = app.switch_to_tab(1);
        app.doc.overwrite(0, b"b").unwrap();
        let _ = app.switch_to_tab(0);

        // A background save of alpha lands after a newer edit, so alpha stays dirty.
        app.doc.insert(0, b"I").unwrap();
        let _ = app.update(Message::Save);
        let generation = app.op_gen;
        let saved_epoch = app.doc.edit_epoch();
        let snap = app.doc.snapshot();
        app.doc.overwrite(10, b"NEW").unwrap();
        snap.write_atomic_to_path(&file_a, &std::sync::atomic::AtomicBool::new(false), |_| {})
            .unwrap();
        let _ = app.update(Message::SaveCompleted {
            generation,
            path: file_a.clone(),
            saved_epoch,
            result: Ok(()),
        });
        assert!(app.doc.is_dirty());

        // Closing the window asks about each dirty tab once: discarding alpha moves on to
        // beta, and discarding beta closes the window instead of asking about alpha again.
        let win = window::Id::unique();
        let _ = app.update(Message::WindowEvent(win, window::Event::CloseRequested));
        assert_eq!(app.active_tab_index(), 0);
        assert!(matches!(
            app.pending_confirm,
            Some(super::PendingAction::CloseWindow(_))
        ));
        let _ = app.update(Message::ConfirmDiscardAndContinue);
        assert_eq!(app.active_tab_index(), 1);
        assert!(matches!(
            app.pending_confirm,
            Some(super::PendingAction::CloseWindow(_))
        ));
        let _ = app.update(Message::ConfirmDiscardAndContinue);
        assert!(app.pending_confirm.is_none(), "{}", app.status_message);
        assert_eq!(app.first_dirty_tab_index(), None);

        // Alpha's file keeps the save that landed, beta's is untouched.
        let mut saved = vec![0u8; 65];
        saved[0] = b'I';
        assert_eq!(std::fs::read(&file_a).unwrap(), saved);
        assert_eq!(std::fs::read(&file_b).unwrap(), b"BETA");
    }

    #[test]
    fn diff_merge_is_refused_after_undo_and_new_edit() {
        let mut app = test_app();
        app.doc.overwrite(0, b"Q").unwrap();
        let right = nybble_core::Document::from_bytes(vec![0x5Au8; 64], true);
        app.init_diff_session(right, "Right".to_owned(), false);
        let diff_res = nybble_core::diff_sources(
            &app.doc.snapshot(),
            &app.diff.as_ref().unwrap().right_doc.snapshot(),
            nybble_core::DiffOptions::default(),
            &std::sync::atomic::AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        let generation = app.diff.as_ref().unwrap().diff_gen;
        let _ = app.update(Message::DiffCompleted {
            generation,
            result: Ok(diff_res),
        });

        // Undo plus a different edit bring the revision back to the one the diff was
        // computed at, but the hunk offsets no longer match the document.
        let revision = app.doc.revision();
        app.doc.undo().unwrap();
        app.doc.delete(0, 8).unwrap();
        assert_eq!(app.doc.revision(), revision);

        let before = app.doc.read_vec(0, 64).unwrap();
        let _ = app.update(Message::DiffMergeHunkToLeft(0));
        assert!(app.status_message.contains("stale"));
        assert_eq!(app.doc.read_vec(0, 64).unwrap(), before);
    }

    #[test]
    fn results_for_saved_state_stay_valid_after_save_until_next_edit() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("alias.bin");
        std::fs::write(&path, vec![0x11u8; 64]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });

        app.doc.overwrite(0, b"A").unwrap();
        let _ = app.update(Message::Save);
        let generation = app.op_gen;
        let saved_epoch = app.doc.edit_epoch();
        app.doc
            .snapshot()
            .write_atomic_to_path(&path, &std::sync::atomic::AtomicBool::new(false), |_| {})
            .unwrap();
        let _ = app.update(Message::SaveCompleted {
            generation,
            path: path.clone(),
            saved_epoch,
            result: Ok(()),
        });
        assert!(!app.doc.is_dirty());
        assert_ne!(app.doc.edit_epoch(), saved_epoch);

        // A minimap computed for the saved bytes before the save rebound the document applies.
        let sample = vec![
            nybble_core::MinimapBucket {
                entropy: 1.0,
                zero_ratio: 0.0,
                ascii_ratio: 0.0,
            };
            4
        ];
        app.minimap_buckets.clear();
        let _ = app.update(Message::MinimapComputed {
            generation: app.minimap_gen,
            revision: saved_epoch,
            buckets: Ok(sample.clone()),
        });
        assert_eq!(app.minimap_buckets.len(), 4);

        // After another edit, results for the saved state are stale.
        app.doc.overwrite(1, b"B").unwrap();
        app.minimap_buckets.clear();
        let _ = app.update(Message::MinimapComputed {
            generation: app.minimap_gen,
            revision: saved_epoch,
            buckets: Ok(sample),
        });
        assert!(app.minimap_buckets.is_empty());
    }

    #[test]
    fn save_is_refused_while_another_save_is_running() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("busy.bin");
        std::fs::write(&path, vec![0u8; 64]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });

        app.doc.overwrite(0, b"A").unwrap();
        let _ = app.update(Message::Save);
        assert!(
            app.active_progress
                .as_ref()
                .is_some_and(|p| p.label == "Saving")
        );
        let generation = app.op_gen;

        // A second save, whether patched in place or streamed, must not race the first:
        // the older snapshot could otherwise be renamed over the newer save.
        app.doc.set_in_place_threshold_for_tests(0);
        app.doc.overwrite(1, b"B").unwrap();
        let _ = app.update(Message::Save);
        assert_eq!(app.op_gen, generation);
        assert!(app.status_message.contains("Wait for active save"));
        assert_eq!(std::fs::read(&path).unwrap(), vec![0u8; 64]);
        assert!(app.doc.is_dirty());

        // Save As is refused the same way instead of cancelling the running save.
        app.status_message.clear();
        let _ = app.update(Message::SaveAsDialogPicked(Some(
            dir.path().join("copy.bin"),
        )));
        assert_eq!(app.op_gen, generation);
        assert!(app.status_message.contains("Wait for active save"));
    }

    #[test]
    fn other_operations_never_cancel_or_hide_a_running_save() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempdir().unwrap();
        let path = dir.path().join("busy.bin");
        std::fs::write(&path, vec![0u8; 64]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let saving = |app: &NybbleApp| {
            app.active_progress
                .as_ref()
                .is_some_and(|p| p.label == "Saving")
        };

        app.doc.overwrite(0, b"A").unwrap();
        let _ = app.update(Message::Save);
        assert!(saving(&app));
        let generation = app.op_gen;
        let save_cancel = std::sync::Arc::clone(app.active_cancel.as_ref().unwrap());
        let saved_epoch = app.doc.edit_epoch();
        let snap = app.doc.snapshot();

        // A search (or any other operation that shows progress) would cancel the save and
        // take its place, after which a second save could start; they wait for the save.
        app.search_input = "00".to_owned();
        app.replace_input = "11".to_owned();
        app.selection = Some((0, 3));
        for message in [
            Message::StartSearch(super::SearchDirection::Forward),
            Message::StartFindAll,
            Message::StartReplaceAll,
            Message::StartExtractStrings,
            Message::ComputeCustomCrc,
            Message::SaveSelectionPicked(Some(dir.path().join("selection.bin"))),
            Message::ExportHexDumpPicked(Some(dir.path().join("dump.txt"))),
            Message::ExportPatchPicked(
                nybble_core::PatchFormat::Ips,
                Some(dir.path().join("edits.ips")),
            ),
            Message::ReloadExternalFile,
        ] {
            let name = format!("{message:?}");
            app.status_message.clear();
            let _ = app.update(message);
            assert!(
                app.status_message
                    .starts_with("Wait for active save to finish before"),
                "{name}: {}",
                app.status_message
            );
            assert_eq!(app.op_gen, generation, "{name}");
            assert!(!save_cancel.load(Ordering::Relaxed), "{name}");
            assert!(saving(&app), "{name}");
        }
        let _ = app.update(Message::Save);
        assert_eq!(app.op_gen, generation);
        assert!(app.status_message.contains("before saving again"));

        // A diff, which reruns after every edit, does not replace the save's progress.
        let right = nybble_core::Document::from_bytes(vec![0x5Au8; 64], true);
        app.init_diff_session(right, "Right".to_owned(), false);
        let _ = app.spawn_diff_task();
        let diff_generation = app.diff.as_ref().unwrap().diff_gen;
        let _ = app.update(Message::DiffProgressUpdate {
            generation: diff_generation,
            scanned: 1,
            total: 64,
            hunks: 1,
        });
        assert!(saving(&app));

        // Once the save reports back, other operations run again.
        snap.write_atomic_to_path(&path, &AtomicBool::new(false), |_| {})
            .unwrap();
        let _ = app.update(Message::SaveCompleted {
            generation,
            path: path.clone(),
            saved_epoch,
            result: Ok(()),
        });
        assert!(!app.doc.is_dirty());
        assert!(app.active_progress.is_none());
        let _ = app.update(Message::StartSearch(super::SearchDirection::Forward));
        assert!(app.op_gen > generation);
        assert!(
            app.active_progress
                .as_ref()
                .is_some_and(|p| p.label == "Searching")
        );
    }

    #[test]
    fn a_cancelled_save_that_still_completed_is_finalized() {
        use std::sync::atomic::AtomicBool;

        let dir = tempdir().unwrap();
        let path = dir.path().join("cancelled.bin");
        std::fs::write(&path, vec![0u8; 64]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });

        app.doc.overwrite(0, b"A").unwrap();
        let _ = app.update(Message::Save);
        let generation = app.op_gen;
        let saved_epoch = app.doc.edit_epoch();
        let snap = app.doc.snapshot();
        app.doc.overwrite(1, b"B").unwrap();

        // The user cancels, but the save is already moving its file into place.
        let _ = app.update(Message::CancelActiveOp);
        assert!(app.active_progress.is_none());
        assert_ne!(app.op_gen, generation);
        // Until it reports back, nothing may take its place.
        let cancelled_gen = app.op_gen;
        app.search_input = "00".to_owned();
        let _ = app.update(Message::StartSearch(super::SearchDirection::Forward));
        assert!(app.status_message.contains("Wait for active save"));
        assert_eq!(app.op_gen, cancelled_gen);

        snap.write_atomic_to_path(&path, &AtomicBool::new(false), |_| {})
            .unwrap();
        let _ = app.update(Message::SaveCompleted {
            generation,
            path: path.clone(),
            saved_epoch,
            result: Ok(()),
        });
        assert!(app.status_message.contains("newer edits remain unsaved"));

        // The file holds the first edit only, so undoing both edits must not make the
        // document look saved.
        let _ = app.update(Message::Undo);
        let _ = app.update(Message::Undo);
        assert_eq!(app.doc.read_vec(0, 2).unwrap(), [0, 0]);
        assert_eq!(&std::fs::read(&path).unwrap()[..2], b"A\0");
        assert!(app.doc.is_dirty());

        // And with nothing edited since, a cancelled save that completed leaves the document
        // clean, as its file is.
        app.doc.overwrite(0, b"C").unwrap();
        let _ = app.update(Message::Save);
        let generation = app.op_gen;
        let saved_epoch = app.doc.edit_epoch();
        let snap = app.doc.snapshot();
        let _ = app.update(Message::CancelActiveOp);
        snap.write_atomic_to_path(&path, &AtomicBool::new(false), |_| {})
            .unwrap();
        let _ = app.update(Message::SaveCompleted {
            generation,
            path: path.clone(),
            saved_epoch,
            result: Ok(()),
        });
        assert!(!app.doc.is_dirty());
        assert_eq!(app.doc.read_vec(0, 2).unwrap(), b"C\0");

        // A cancelled save that failed reports why, and frees the way for other operations.
        app.doc.overwrite(0, b"D").unwrap();
        let _ = app.update(Message::Save);
        let generation = app.op_gen;
        let saved_epoch = app.doc.edit_epoch();
        let _ = app.update(Message::CancelActiveOp);
        let _ = app.update(Message::SaveCompleted {
            generation,
            path: path.clone(),
            saved_epoch,
            result: Err("Save failed: operation cancelled".to_owned()),
        });
        assert_eq!(app.status_message, "Save failed: operation cancelled");
        assert!(app.doc.is_dirty());
        let _ = app.update(Message::StartSearch(super::SearchDirection::Forward));
        assert!(
            app.active_progress
                .as_ref()
                .is_some_and(|p| p.label == "Searching")
        );
    }

    #[test]
    fn closing_the_window_after_cancelling_a_save_goes_on_once_the_save_reports_back() {
        use std::sync::atomic::AtomicBool;

        let dir = tempdir().unwrap();
        let path = dir.path().join("cancelled.bin");
        std::fs::write(&path, vec![0u8; 64]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let win = window::Id::unique();
        let asks_to_save_before_closing = |app: &NybbleApp| {
            matches!(app.pending_confirm, Some(super::PendingAction::CloseWindow(id)) if id == win)
                && app.status_message == "Save changes before closing?"
        };

        // The user cancels a save and closes the window before the save reports back: the
        // close waits for the save...
        app.doc.overwrite(0, b"A").unwrap();
        let _ = app.update(Message::Save);
        let generation = app.op_gen;
        let saved_epoch = app.doc.edit_epoch();
        let _ = app.update(Message::CancelActiveOp);
        let _ = app.update(Message::WindowEvent(win, window::Event::CloseRequested));
        assert_eq!(app.status_message, "Finishing save before closing...");
        assert!(app.pending_confirm.is_none());
        // ...and then asks about the changes that the cancelled save did not keep.
        let _ = app.update(Message::SaveCompleted {
            generation,
            path: path.clone(),
            saved_epoch,
            result: Err("Save failed: operation cancelled".to_owned()),
        });
        assert!(asks_to_save_before_closing(&app), "{}", app.status_message);
        assert!(app.doc.is_dirty());
        let _ = app.update(Message::ConfirmCancel);

        // Likewise when the cancelled save still completed, with edits made since.
        let _ = app.update(Message::Save);
        let generation = app.op_gen;
        let saved_epoch = app.doc.edit_epoch();
        let snap = app.doc.snapshot();
        app.doc.overwrite(1, b"B").unwrap();
        let _ = app.update(Message::CancelActiveOp);
        let _ = app.update(Message::WindowEvent(win, window::Event::CloseRequested));
        assert!(app.pending_confirm.is_none());
        snap.write_atomic_to_path(&path, &AtomicBool::new(false), |_| {})
            .unwrap();
        let _ = app.update(Message::SaveCompleted {
            generation,
            path: path.clone(),
            saved_epoch,
            result: Ok(()),
        });
        assert!(asks_to_save_before_closing(&app), "{}", app.status_message);
        assert!(app.doc.is_dirty());
        assert_eq!(&std::fs::read(&path).unwrap()[..2], b"A\0");
    }

    #[cfg(unix)]
    #[test]
    fn save_patches_a_hard_linked_file_in_place_or_explains_why_not() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("shared.bin");
        let other = dir.path().join("other-name.bin");
        std::fs::write(&path, vec![0u8; 64]).unwrap();
        std::fs::hard_link(&path, &other).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });

        // Replacing the file would leave the other name with the old contents.
        app.doc.overwrite(0, b"EDIT").unwrap();
        let _ = app.update(Message::Save);
        assert_eq!(app.status_message, "Saved (InPlaceOverwrite)");
        assert_eq!(&std::fs::read(&other).unwrap()[..4], b"EDIT");
        assert!(!app.doc.is_dirty());

        app.doc.insert(0, b">").unwrap();
        let _ = app.update(Message::Save);
        assert!(
            app.status_message.contains("2 hard links"),
            "{}",
            app.status_message
        );
        assert!(app.active_progress.is_none());
        assert!(app.doc.is_dirty());
        assert_eq!(std::fs::read(&path).unwrap().len(), 64);
    }

    #[cfg(unix)]
    #[test]
    fn save_patches_a_file_in_place_when_its_directory_is_not_writable() {
        use std::os::unix::fs::PermissionsExt;

        let dir = tempdir().unwrap();
        let locked = dir.path().join("locked");
        std::fs::create_dir(&locked).unwrap();
        let path = locked.join("small.bin");
        std::fs::write(&path, vec![0u8; 64]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let set_mode = |mode| {
            std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(mode)).unwrap();
        };
        set_mode(0o555);
        // A user who may write there anyway (root) cannot test this.
        if std::fs::File::create(locked.join("probe")).is_ok() {
            set_mode(0o755);
            eprintln!(
                "save_patches_a_file_in_place_when_its_directory_is_not_writable skipped: \
                 this user may write to a read-only directory"
            );
            return;
        }

        // No temporary file can be created next to the file to replace it, but edits that
        // only overwrite bytes are saved in place.
        app.doc.overwrite(0, b"EDIT").unwrap();
        let _ = app.update(Message::Save);
        assert_eq!(app.status_message, "Saved (InPlaceOverwrite)");
        assert_eq!(&std::fs::read(&path).unwrap()[..4], b"EDIT");
        assert!(!app.doc.is_dirty());
        set_mode(0o755);
    }

    #[test]
    fn save_streams_full_buffer_when_large_file_was_replaced() {
        const LEN: u64 = 64 * 1024 * 1024;
        let dir = tempdir().unwrap();
        let path = dir.path().join("large.img");
        std::fs::File::create(&path).unwrap().set_len(LEN).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        app.doc.overwrite(16, b"EDIT").unwrap();

        // The path still names the open file: Smart patches it in place synchronously.
        let _ = app.update(Message::Save);
        assert_eq!(app.status_message, "Saved (InPlaceOverwrite)");
        assert!(!app.doc.is_dirty());

        // A build tool replaces the file; the next save must not patch the replacement.
        app.doc.overwrite(32, b"MORE").unwrap();
        let tmp = dir.path().join("large.img.new");
        std::fs::write(&tmp, [0xBB; 4096]).unwrap();
        std::fs::File::options()
            .write(true)
            .open(&tmp)
            .unwrap()
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .unwrap();
        std::fs::rename(&tmp, &path).unwrap();
        let _ = app.update(Message::Save);
        assert!(
            app.active_progress
                .as_ref()
                .is_some_and(|p| p.label == "Saving")
        );
        assert_eq!(std::fs::read(&path).unwrap(), vec![0xBB; 4096]);
    }

    /// Writes `contents` to `path` with a modification time in the past, so a later rewrite
    /// is always detected regardless of timestamp granularity.
    fn write_with_past_mtime(path: &std::path::Path, contents: &[u8]) {
        std::fs::write(path, contents).unwrap();
        std::fs::File::options()
            .write(true)
            .open(path)
            .unwrap()
            .set_modified(
                std::time::SystemTime::UNIX_EPOCH + std::time::Duration::from_secs(1 << 30),
            )
            .unwrap();
    }

    #[test]
    fn keep_after_in_place_rewrite_keeps_edits_over_new_contents() {
        use super::ExternalChange;
        let dir = tempdir().unwrap();
        let path = dir.path().join("inplace.bin");
        write_with_past_mtime(&path, &[0xAA; 4096]);
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.doc.read_vec(0, 4).unwrap(), [0xAA; 4]);
        app.doc.overwrite(100, b"EDIT").unwrap();

        // Another program rewrites the same file in place.
        std::fs::write(&path, [0xBB; 4096]).unwrap();
        let win = window::Id::unique();
        let _ = app.update(Message::WindowEvent(win, window::Event::Focused));
        assert!(app.external_change_detected);
        assert_eq!(
            app.external_change,
            ExternalChange::FileModified { same_len: true }
        );

        // Saving now would mix cached old bytes with new ones, so it is refused.
        let _ = app.update(Message::Save);
        assert!(app.status_message.starts_with("Save failed"));
        assert!(app.active_progress.is_none());
        assert_eq!(std::fs::read(&path).unwrap(), vec![0xBB; 4096]);

        // Keep edits re-reads unedited bytes from the modified file.
        let _ = app.update(Message::KeepExternalFile);
        assert!(!app.external_change_detected);
        assert!(app.status_message.contains("unedited bytes now come from"));
        let mut expected = vec![0xBB; 4096];
        expected[100..104].copy_from_slice(b"EDIT");
        assert_eq!(app.doc.read_vec(0, 8192).unwrap(), expected);
        assert!(app.doc.is_dirty());

        let _ = app.update(Message::Save);
        assert!(
            app.active_progress
                .as_ref()
                .is_some_and(|p| p.label == "Saving")
        );
        let generation = app.op_gen;
        let saved_epoch = app.doc.edit_epoch();
        app.doc
            .snapshot()
            .write_atomic_to_path(&path, &std::sync::atomic::AtomicBool::new(false), |_| {})
            .unwrap();
        let _ = app.update(Message::SaveCompleted {
            generation,
            path: path.clone(),
            saved_epoch,
            result: Ok(()),
        });
        assert!(!app.doc.is_dirty());
        assert_eq!(std::fs::read(&path).unwrap(), expected);
    }

    #[test]
    fn keep_is_refused_when_in_place_rewrite_changed_the_length() {
        use super::ExternalChange;
        let dir = tempdir().unwrap();
        let path = dir.path().join("shrunk.bin");
        write_with_past_mtime(&path, &[0xAA; 4096]);
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        app.doc.overwrite(100, b"EDIT").unwrap();

        std::fs::write(&path, [0xBB; 1000]).unwrap();
        let win = window::Id::unique();
        let _ = app.update(Message::WindowEvent(win, window::Event::Focused));
        assert_eq!(
            app.external_change,
            ExternalChange::FileModified { same_len: false }
        );

        // Edits positioned against the old length cannot be kept; only Reload remains.
        let _ = app.update(Message::KeepExternalFile);
        assert!(app.external_change_detected);
        assert!(app.status_message.starts_with("Cannot keep edits"));
        assert!(app.doc.is_dirty());
        let _ = app.update(Message::Save);
        assert!(app.status_message.starts_with("Save failed"));
        assert_eq!(std::fs::read(&path).unwrap(), vec![0xBB; 1000]);

        let _ = app.update(Message::ReloadExternalFile);
        assert!(!app.external_change_detected);
        assert_eq!(app.doc.read_vec(0, 4096).unwrap(), vec![0xBB; 1000]);
    }

    #[test]
    fn save_as_keeps_edits_to_a_file_that_grew_on_disk() {
        use super::ExternalChange;
        use std::io::Write as _;

        let append = |path: &std::path::Path, bytes: &[u8]| {
            std::fs::File::options()
                .append(true)
                .open(path)
                .unwrap()
                .write_all(bytes)
                .unwrap();
        };
        let dir = tempdir().unwrap();
        let path = dir.path().join("growing.log");
        write_with_past_mtime(&path, &[0xAA; 4096]);
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        app.doc.overwrite(100, b"EDIT").unwrap();
        let mut expected = vec![0xAA; 4096];
        expected[100..104].copy_from_slice(b"EDIT");

        // Another program appends to the file while it is open.
        append(&path, b"appended\n");
        let grown = std::fs::read(&path).unwrap();
        let win = window::Id::unique();
        let _ = app.update(Message::WindowEvent(win, window::Event::Focused));
        assert_eq!(app.external_change, ExternalChange::Appended);
        assert!(app.external_change_detected);
        let (banner, keep) = app.external_banner_text();
        assert!(banner.contains("Save As keeps the edits"), "{banner}");
        assert_eq!(keep, None);

        // Saving over the file would discard what was appended.
        let _ = app.update(Message::Save);
        assert!(
            app.status_message.starts_with("Save failed"),
            "{}",
            app.status_message
        );
        assert_eq!(std::fs::read(&path).unwrap(), grown);

        // Save As keeps the edits in another file, which the document then edits.
        let copy = dir.path().join("copy.bin");
        let _ = app.update(Message::SaveAsDialogPicked(Some(copy.clone())));
        assert!(
            app.active_progress
                .as_ref()
                .is_some_and(|p| p.label == "Saving")
        );
        let generation = app.op_gen;
        let saved_epoch = app.doc.edit_epoch();
        app.doc
            .snapshot()
            .write_atomic_to_path(&copy, &std::sync::atomic::AtomicBool::new(false), |_| {})
            .unwrap();
        let _ = app.update(Message::SaveCompleted {
            generation,
            path: copy.clone(),
            saved_epoch,
            result: Ok(()),
        });
        assert!(!app.doc.is_dirty());
        assert_eq!(app.doc.path(), Some(copy.as_path()));
        assert!(!app.external_change_detected);
        assert_eq!(std::fs::read(&copy).unwrap(), expected);
        assert_eq!(std::fs::read(&path).unwrap(), grown);

        // Without edits, the banner only offers to show the new bytes.
        append(&copy, b"more\n");
        let _ = app.update(Message::WindowEvent(win, window::Event::Focused));
        assert_eq!(app.external_change, ExternalChange::Appended);
        let (banner, keep) = app.external_banner_text();
        assert_eq!(banner, "File grew on disk; reload to see the new bytes.");
        assert_eq!(keep, None);
    }

    #[test]
    fn inspector_edit_clears_on_cursor_move_and_utf8_editable_on_non_utf8_bytes() {
        let mut app = test_app();
        // Byte 0 of demo PNG is 0x89 (invalid UTF-8 lead byte)
        assert_eq!(app.doc.read_vec(0, 1).unwrap(), [0x89]);

        let _ = app.update(Message::BeginInspectorEdit(
            InspectorField::U8,
            "137".to_owned(),
        ));
        assert!(app.inspector_edit.is_some());

        // Moving cursor via navigation clears stale inspector_edit so CommitInspectorEdit is a no-op
        let _ = app.update(Message::GoToInputChanged("0x4".to_owned()));
        let _ = app.update(Message::SubmitGoTo);
        assert!(app.inspector_edit.is_none());
        let _ = app.update(Message::CommitInspectorEdit);
        assert!(!app.doc.is_dirty());

        // Overwrite non-UTF-8 byte 0 using UTF-8 inspector field
        let _ = app.update(Message::GoToInputChanged("0x0".to_owned()));
        let _ = app.update(Message::SubmitGoTo);
        let _ = app.update(Message::BeginInspectorEdit(
            InspectorField::Utf8,
            String::new(),
        ));
        let _ = app.update(Message::InspectorInputChanged("Z".to_owned()));
        let _ = app.update(Message::CommitInspectorEdit);
        assert_eq!(app.doc.read_vec(0, 1).unwrap(), [b'Z']);
    }

    #[test]
    fn replace_current_empty_deletion_and_non_matching_cursor_behavior() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("rep_cur.bin");
        std::fs::write(&path, b"XX_AA_AA_YY").unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });

        let _ = app.update(Message::ToggleSearchMode); // Hex -> Utf8
        let _ = app.update(Message::SearchInputChanged("AA".to_owned()));
        let _ = app.update(Message::ReplaceInputChanged(String::new())); // empty deletion

        // Cursor at 0 ("XX"): non-matching cursor must NOT corrupt document bytes!
        app.cursor = 0;
        let _ = app.update(Message::ReplaceCurrent);
        assert!(!app.doc.is_dirty());
        assert_eq!(app.doc.read_vec(0, 11).unwrap(), b"XX_AA_AA_YY");

        // Cursor at 3 ("AA"): deletes matched 2-byte span and lands at 3 (where "_AA_YY" starts)
        app.cursor = 3;
        let _ = app.update(Message::ReplaceCurrent);
        assert_eq!(app.doc.read_vec(0, 16).unwrap(), b"XX__AA_YY");
        assert_eq!(app.cursor, 3);
    }

    /// Finds and replaces all matches as [`Message::StartReplaceAll`] does, except that it does
    /// not search in a thread and changes at most `max_places` separate matches.
    fn finish_replace_all(app: &mut NybbleApp, max_places: usize) {
        let query = app.build_search_query().unwrap();
        let cancel = std::sync::atomic::AtomicBool::new(false);
        let snapshot = app.doc.snapshot();
        let matches =
            super::find_matches_to_replace(&snapshot, &query, max_places, &cancel, |_| {});
        let _ = app.update(Message::ReplaceAllMatchesFound {
            generation: app.op_gen,
            revision: app.doc.edit_epoch(),
            replacement: app.parse_replace_bytes().unwrap(),
            matches,
        });
    }

    #[test]
    fn replace_all_replaces_every_match_as_one_undo_step() {
        let mut app = test_app();
        let _ = app.update(Message::SearchInputChanged("0A".to_owned()));
        let _ = app.update(Message::ReplaceInputChanged("0D 0A".to_owned()));
        // Replace All used to stop after 100,000 matches. Adjacent ones count as one place.
        for (before, after, count) in [
            (b"line\n".as_slice(), b"line\r\n".as_slice(), 150_000),
            (b"\n", b"\r\n", 6_000_000),
        ] {
            app.doc = nybble_core::Document::from_bytes(before.repeat(count), false);
            finish_replace_all(&mut app, super::MAX_REPLACE_ALL_PLACES);
            let shown = format!("Replaced {count} occurrence(s) (1 undo step)");
            assert_eq!(app.status_message, shown);
            assert!(app.doc.read_vec(0, usize::MAX).unwrap() == after.repeat(count));

            let _ = app.update(Message::Undo);
            assert!(!app.doc.is_dirty() && !app.doc.can_undo());
            assert!(app.doc.read_vec(0, usize::MAX).unwrap() == before.repeat(count));
        }
    }

    #[test]
    fn saves_and_other_operations_wait_for_a_running_replace_all() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("a.wav");
        // The size in the header is wrong, which the check before a save reports.
        std::fs::write(&path, b"RIFF....WAVE x x").unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        app.doc.set_in_place_threshold_for_tests(0);
        app.doc.overwrite(12, b"-").unwrap();
        let other = nybble_core::Document::from_bytes(b"other".to_vec(), true);
        app.init_diff_session(other, "Other".to_owned(), false);
        app.search_mode = super::SearchMode::Utf8;
        let _ = app.update(Message::SearchInputChanged("x".to_owned()));
        let _ = app.update(Message::ReplaceInputChanged("yy".to_owned()));
        let _ = app.update(Message::StartReplaceAll);
        let generation = app.op_gen;

        // A comparison that runs at the same time does not hide it.
        let _ = app.spawn_diff_task();
        let _ = app.update(Message::DiffProgressUpdate {
            generation: app.diff.as_ref().unwrap().diff_gen,
            scanned: 1,
            total: 16,
            hunks: 1,
        });
        for save in [
            Message::Save,
            Message::SaveAsDialogPicked(Some(dir.path().join("b.wav"))),
        ] {
            app.after_save_action = Some(super::PendingAction::CloseTab(0));
            let _ = app.update(save);
            let shown = "Wait for Replace All to finish before saving";
            assert_eq!(app.status_message, shown);
            assert!(app.after_save_action.is_none() && app.integrity_checklist.is_none());
            assert!(!app.save_in_progress() && app.doc.is_dirty());
        }
        app.selection = Some((0, 3));
        for operation in [
            Message::StartFindAll,
            Message::SaveSelectionPicked(Some(dir.path().join("selection.bin"))),
        ] {
            app.status_message.clear();
            let _ = app.update(operation);
            let shown = "Wait for Replace All to finish before ";
            assert!(app.status_message.starts_with(shown));
        }
        assert_eq!(app.op_gen, generation);

        // The checklist would write what it found before the replacement.
        let _ = app.update(Message::RunIntegrityCheck);
        assert!(app.integrity_checklist.is_some());
        // The comparison would start again after the replacement, and its progress would hide
        // that of Replace All if it was left behind.
        app.close_diff_session();
        finish_replace_all(&mut app, 2);
        assert!(app.integrity_checklist.is_none());
        assert_eq!(app.doc.read_vec(0, 32).unwrap(), b"RIFF....WAVE-yy yy");

        let _ = app.update(Message::Save);
        let _ = app.update(Message::IntegritySaveAnyway);
        assert!(app.save_in_progress());
    }

    #[test]
    fn a_tab_that_is_left_says_that_its_replace_all_was_cancelled() {
        let mut app = test_app();
        let _ = app.update(Message::SearchInputChanged("0A".to_owned()));
        let _ = app.update(Message::ReplaceInputChanged("0D 0A".to_owned()));
        let _ = app.update(Message::StartReplaceAll);
        let _ = app.update(Message::NewFile);
        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.status_message, "Operation cancelled");
    }

    #[test]
    fn replace_all_changes_nothing_if_it_cannot_replace_every_match() {
        let mut app = test_app();
        app.search_mode = super::SearchMode::Regex;
        let _ = app.update(Message::SearchInputChanged("[0-9]+".to_owned()));
        let _ = app.update(Message::ReplaceInputChanged("_".to_owned()));
        for (before, after, shown) in [
            ("a 12 34", "a _ _", "Replaced 2 occurrence(s) (1 undo step)"),
            (
                "a 12 34 5",
                "a 12 34 5",
                "Regex Replace All requires fixed-length matches",
            ),
            (
                "a 12 34 56 7",
                "a 12 34 56 7",
                "Nothing replaced: Replace All changes at most 2 ",
            ),
            ("a b", "a b", "No matches to replace"),
        ] {
            app.doc = nybble_core::Document::from_bytes(before.as_bytes().to_vec(), false);
            finish_replace_all(&mut app, 2);
            assert!(
                app.status_message.starts_with(shown),
                "{}",
                app.status_message
            );
            assert_eq!(app.doc.read_vec(0, 32).unwrap(), after.as_bytes());
            assert_eq!(app.doc.can_undo(), before != after);
        }

        // Matches that were found before an edit may lie elsewhere now.
        let revision = app.doc.edit_epoch();
        app.doc.insert(0, b"1").unwrap();
        let mut matches = nybble_core::MatchRuns::default();
        matches.push(nybble_core::SearchMatch { offset: 0, len: 1 });
        let _ = app.update(Message::ReplaceAllMatchesFound {
            generation: app.op_gen,
            revision,
            replacement: b"_".to_vec(),
            matches: Ok(matches),
        });
        assert_eq!(
            app.status_message,
            "Document changed during search; Replace All aborted"
        );
        assert_eq!(app.doc.read_vec(0, 32).unwrap(), b"1a b");
    }

    #[test]
    fn replace_changes_a_selection_only_if_it_is_a_match() {
        for (find, selection, expected, search_start) in [
            // Not in the file, elsewhere, across the start, and longer or shorter than a match.
            ("none", Some((2, 9)), "0123456789AB", Some(2)),
            (" ", Some((2, 9)), "0123456789AB", Some(2)),
            ("AB", Some((2, 9)), "0123456789AB", Some(2)),
            ("12", Some((2, 9)), "0123456789AB", Some(2)),
            ("23", Some((2, 9)), "0123456789AB", Some(2)),
            ("AB", Some((10, 10)), "0123456789AB", Some(10)),
            // Exactly the match, selected in either direction, or a match at the cursor.
            ("AB", Some((10, 11)), "0123456789___", Some(13)),
            ("AB", Some((11, 10)), "0123456789___", Some(13)),
            ("01", None, "___23456789AB", Some(3)),
            // Nothing to search for: the selection, or the bytes at the cursor.
            ("", Some((2, 9)), "01___AB", None),
            ("", None, "___3456789AB", None),
        ] {
            let mut app = test_app();
            app.doc = nybble_core::Document::from_bytes(b"0123456789AB".to_vec(), false);
            app.search_mode = super::SearchMode::Utf8;
            app.selection = selection;
            let _ = app.update(Message::SearchInputChanged(find.to_owned()));
            let _ = app.update(Message::ReplaceInputChanged("___".to_owned()));
            let _ = app.update(Message::ReplaceCurrent);

            let case = format!("{find:?} with {selection:?} selected");
            let bytes = app.doc.read_vec(0, 32).unwrap();
            assert_eq!(String::from_utf8_lossy(&bytes), expected, "{case}");
            // The selection stays only if nothing was replaced.
            let kept = selection.filter(|_| !app.doc.is_dirty());
            assert_eq!(app.selection, kept, "{case}");
            // Where the search for the match to replace, or for the next one, started.
            let search = search_start.map(|at| (super::SearchDirection::Forward, at));
            assert_eq!(SEARCH_START.take(), search, "{case}");
        }
    }

    #[test]
    fn replace_selects_a_match_before_replacing_it() {
        let mut app = test_app();
        app.doc = nybble_core::Document::from_bytes(b"x ID=12 ID=345".to_vec(), false);
        app.search_mode = super::SearchMode::Regex;
        let _ = app.update(Message::ReplaceInputChanged("_".to_owned()));

        // A search text that is not complete yet changes nothing.
        app.selection = Some((0, 1));
        let _ = app.update(Message::SearchInputChanged("ID=[0-9".to_owned()));
        let _ = app.update(Message::ReplaceCurrent);
        assert!(!app.doc.is_dirty());
        assert!(app.status_message.starts_with("Regex error: "));

        let _ = app.update(Message::SearchInputChanged("ID=[0-9]+".to_owned()));
        for (offset, match_len, expected) in [(2, 5, "x _ ID=345"), (4, 6, "x _ _")] {
            app.selection = Some((0, 1));
            let before = app.doc.edit_epoch();
            let _ = app.update(Message::ReplaceCurrent);
            assert_eq!(app.doc.edit_epoch(), before);
            let _ = app.update(Message::SearchCompleted {
                generation: app.op_gen,
                match_len,
                wrapped: false,
                result: Ok(Some(offset)),
            });
            let end = offset + match_len as u64 - 1;
            assert_eq!(app.selection, Some((offset, end)));
            let _ = app.update(Message::ReplaceCurrent);
            let bytes = app.doc.read_vec(0, 32).unwrap();
            assert_eq!(String::from_utf8_lossy(&bytes), expected);
        }

        // Each match is one undo step.
        let _ = app.update(Message::Undo);
        assert_eq!(app.doc.read_vec(0, 32).unwrap(), b"x _ ID=345");
    }

    #[test]
    fn replace_sees_matches_that_take_more_or_fewer_bytes_than_the_search_text() {
        let mut app = test_app();
        app.search_mode = super::SearchMode::Utf8;
        // Ignoring case, a 3-byte "ẞ" matches a 2-byte "ß", and "å" the 3-byte Angstrom sign.
        for (find, bytes) in [("ß", "ẞ".repeat(20)), ("\u{212B}", "å".repeat(20))] {
            let _ = app.update(Message::SearchInputChanged(find.repeat(19)));
            let query = app.build_search_query().unwrap();
            app.doc = nybble_core::Document::from_bytes(bytes.into_bytes(), false);
            assert!(
                app.match_at(&query, 0)
                    .is_some_and(|(_, end)| end < app.doc.len())
            );
            assert_eq!(app.match_at(&query, 1), None);
        }

        // The longest match that a regex search selects.
        let query = super::SearchQuery::Regex {
            pattern: "a+".to_owned(),
            case_sensitive: true,
        };
        app.doc = nybble_core::Document::from_bytes(vec![b'a'; 5000], false);
        assert_eq!(app.match_at(&query, 1), Some((1, 4096)));
    }

    #[test]
    fn reload_schemas_reports_concrete_error_message() {
        let dir = tempdir().unwrap();
        // A config folder with a long path, which the error's first line starts with: the message
        // names the file and gives the reason all the same.
        let cfg_dir = dir.path().join("c".repeat(100)).join("cfg_err");
        let schemas_dir = user_schemas_dir(&cfg_dir);
        std::fs::create_dir_all(&schemas_dir).unwrap();
        let text = "not valid = toml [";
        std::fs::write(schemas_dir.join("broken.toml"), text).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            bytes_per_row: Some(16),
            config_dir: Some(cfg_dir),
            ..LaunchConfig::default()
        });

        let _ = app.update(Message::ReloadSchemas);
        let shown = &app.status_message;
        assert!(shown.contains("(1 error(s)): broken.toml: "), "{shown}");
        assert!(shown.contains(&schema_error_reason(text)), "{shown}");
        assert!(!shown.contains("ccc"), "{shown}");
    }

    #[test]
    fn reload_schemas_names_a_schema_file_given_by_path_that_fails() {
        let dir = tempdir().unwrap();
        let long = dir.path().join("d".repeat(100));
        std::fs::create_dir_all(&long).unwrap();
        let path = long.join("mine.toml");
        std::fs::write(&path, "name = \"Mine\"\nid = \"mine\"\n").unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            bytes_per_row: Some(16),
            schema: Some(path.clone()),
            config_dir: Some(dir.path().join("cfg")),
            ..LaunchConfig::default()
        });
        assert!(app.explicit_schema.is_some(), "{}", app.status_message);

        let text = "not valid = toml [";
        std::fs::write(&path, text).unwrap();
        let _ = app.update(Message::ReloadSchemas);
        let shown = &app.status_message;
        assert!(shown.contains("(1 error(s)): mine.toml: "), "{shown}");
        assert!(shown.contains(&schema_error_reason(text)), "{shown}");
    }

    /// The last line of the error that `text` fails to load as a schema with: for a TOML parse
    /// error, the reason, which follows the line it quotes and the caret line under that.
    fn schema_error_reason(text: &str) -> String {
        let err = nybble_formats::SchemaSpec::from_toml(text)
            .unwrap_err()
            .to_string();
        let reason = err.lines().rfind(|line| !line.trim().is_empty());
        reason.unwrap_or_else(|| panic!("{err}")).to_owned()
    }

    #[test]
    fn status_error_text_keeps_the_reason_of_a_long_error() {
        // A parse error near the end of a line of 100 characters: the error quotes the line and
        // puts a caret line under it, which took up the whole status message before the reason.
        let text = format!("name = \"{}\" junk\n", "A".repeat(90));
        let reason = schema_error_reason(&text);
        let err = nybble_formats::SchemaSpec::from_toml(&text).unwrap_err();
        assert!(err.to_string().chars().count() > super::MAX_STATUS_ERROR_CHARS);
        let shown = super::status_error_text(&err);
        assert!(
            shown.chars().count() <= super::MAX_STATUS_ERROR_CHARS,
            "{shown}"
        );
        assert!(
            shown.starts_with("schema TOML parse error: TOML parse error at line 1, column "),
            "{shown}"
        );
        assert!(shown.ends_with(&format!(" ... {reason}")), "{shown}");
        assert!(!shown.contains('\n') && !shown.contains("AAAA"), "{shown}");

        // Shorter errors are shown whole; a long line on its own keeps both of its ends.
        let short = "invalid schema: magic pattern exceeds 256 bytes";
        assert_eq!(super::status_error_text(&short), short);
        let long = format!("expected a mapping, found {}!", "x".repeat(1_000));
        let shown = super::status_error_text(&long);
        assert_eq!(shown.chars().count(), super::MAX_STATUS_ERROR_CHARS);
        assert!(
            shown.starts_with("expected a mapping, found xxx"),
            "{shown}"
        );
        assert!(
            shown.contains("x...x") && shown.ends_with("xxx!"),
            "{shown}"
        );
    }

    #[test]
    fn schema_errors_in_the_status_bar_are_cut_short() {
        // A TOML parse error quotes the whole line it is on, so a schema with one long bad line
        // put hundreds of kilobytes into the status bar, which is laid out on every frame. Cut
        // short, it still says why the schema did not load.
        let dir = tempdir().unwrap();
        let bad = dir.path().join("long_line.toml");
        let text = format!("name = \"{}\" junk\n", "A".repeat(100_000));
        std::fs::write(&bad, &text).unwrap();
        let reason = schema_error_reason(&text);
        let check = |status: &str, prefix: &str| {
            let at = status
                .find(prefix)
                .unwrap_or_else(|| panic!("no {prefix:?} in status"));
            let quoted = &status[at + prefix.len()..];
            assert!(
                quoted.starts_with("schema TOML parse error: TOML parse error at line 1"),
                "{quoted:.200}"
            );
            let chars = quoted.chars().count();
            assert!(chars <= super::MAX_STATUS_ERROR_CHARS, "{chars} chars");
            assert!(quoted.ends_with(&format!(" ... {reason}")), "{quoted}");
        };

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            schema: Some(bad.clone()),
            config_dir: Some(dir.path().join("cfg")),
            ..LaunchConfig::default()
        });
        check(&app.status_message, " | Schema load error: ");
        let _ = app.update(Message::SchemaDialogPicked(Some(bad.clone())));
        check(&app.status_message, "Schema load failed: ");
        let _ = app.update(Message::InstallSchemaPicked(Some(bad)));
        check(&app.status_message, "Schema validation failed: ");

        // A .ksy file that does not convert: its error quotes the line that is no `key: value`
        // entry.
        let ksy = dir.path().join("long_line.ksy");
        let ksy_text = format!("meta:\n  id: long_line\n{}\n", "A".repeat(100_000));
        std::fs::write(&ksy, ksy_text).unwrap();
        let _ = app.update(Message::ImportKsyPicked(Some(ksy)));
        let quoted = app
            .status_message
            .strip_prefix("Kaitai .ksy import failed: ")
            .unwrap_or_else(|| panic!("{:.200}", app.status_message));
        assert!(
            quoted.starts_with("Kaitai YAML parse error: line 3: "),
            "{quoted:.200}"
        );
        let chars = quoted.chars().count();
        assert!(chars <= super::MAX_STATUS_ERROR_CHARS, "{chars} chars");
    }

    #[test]
    fn status_messages_cut_long_typed_text() {
        // A bookmark label, or the text in a field that an error about it quotes, can be pasted
        // text megabytes long, and the status bar, laid out on every frame, quoted it whole.
        let long = "é".repeat(100_000);
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            offset: Some(format!("0x{long}")),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        // An error keeps the start of the text it quotes, and its reason.
        let check = |status: &str, prefix: &str| {
            let at = status
                .find(prefix)
                .unwrap_or_else(|| panic!("no {prefix:?} in {status:.200}"));
            let quoted = &status[at + prefix.len()..];
            let chars = quoted.chars().count();
            assert!(
                chars <= super::MAX_STATUS_ERROR_CHARS,
                "{prefix}: {chars} chars"
            );
            assert!(
                quoted.starts_with("invalid ")
                    && quoted.contains("éé...éé")
                    && quoted.ends_with("': invalid digit found in string"),
                "{prefix}{quoted}"
            );
        };
        check(&app.status_message, " | Offset error: ");
        let _ = app.update(Message::GoToInputChanged(format!("0x{long}")));
        let _ = app.update(Message::SubmitGoTo);
        check(&app.status_message, "Go-To error: ");
        let _ = app.update(Message::BaseAddressInputChanged(format!("0x{long}")));
        let _ = app.update(Message::ApplyBaseAddress);
        check(&app.status_message, "Base address error: ");
        let _ = app.update(Message::SplitChunkSizeChanged(long.clone()));
        let _ = app.update(Message::RequestSplitFile);
        check(&app.status_message, "Chunk size error: ");
        let _ = app.update(Message::SelectStartInputChanged(long.clone()));
        let _ = app.update(Message::SubmitSelectRange);
        check(&app.status_message, "Select start error: ");
        let _ = app.update(Message::SelectStartInputChanged("0".to_owned()));
        let _ = app.update(Message::SelectLenInputChanged(long.clone()));
        let _ = app.update(Message::SubmitSelectRange);
        check(&app.status_message, "Select length error: ");
        let _ = app.update(Message::ToggleSelectByEnd);
        let _ = app.update(Message::SubmitSelectRange);
        check(&app.status_message, "Select end error: ");

        // A bookmark keeps its whole label; the status message quotes the start of it.
        assert_eq!(app.cursor, 0);
        let _ = app.update(Message::BookmarkInputChanged(long.clone()));
        let _ = app.update(Message::AddBookmark);
        assert_eq!(app.bookmarks.len(), 1);
        assert_eq!(app.bookmarks[0].label, long);
        let shown = "é".repeat(super::MAX_STATUS_LABEL_CHARS);
        assert_eq!(app.status_message, format!("Bookmarked 0x0: {shown}..."));
    }

    #[test]
    fn paste_and_patch_errors_in_the_status_bar_are_cut_short() {
        // A paste error quotes a whole Intel HEX or S-Record line, and records pasted without
        // their line breaks are one line; an error about a unified hex patch quotes a hunk span
        // of the file. Each can be megabytes long, and the status bar quoted it whole.
        let check = |status: &str, prefix: &str, start: &str, end: &str| {
            let quoted = status
                .strip_prefix(prefix)
                .unwrap_or_else(|| panic!("{status:.200}"));
            let chars = quoted.chars().count();
            assert!(
                chars <= super::MAX_STATUS_ERROR_CHARS,
                "{prefix}: {chars} chars"
            );
            assert!(
                quoted.starts_with(start) && quoted.contains("...") && quoted.ends_with(end),
                "{status}"
            );
        };
        let mut app = test_app();
        let before = app.doc.read_vec(0, app.doc.len() as usize).unwrap();

        let _ = app.update(Message::ClipboardPaste(Some(
            ":04000000DEADBEEFC4".repeat(50_000),
        )));
        check(
            &app.status_message,
            "Paste error: ",
            "invalid hex pattern: invalid hex record body '04000000DEADBEEFC4:04000000",
            "DEADBEEFC4'",
        );
        let srecord = format!("S107000012345678E4\nS1{}", "Z".repeat(1_000_000));
        let _ = app.update(Message::ClipboardPaste(Some(srecord)));
        check(
            &app.status_message,
            "Paste error: ",
            "invalid hex pattern: invalid hex record body 'ZZZ",
            "ZZZ'",
        );

        let dir = tempdir().unwrap();
        let patch = dir.path().join("long_span.hexpatch");
        std::fs::write(&patch, format!("@@ -{} +0,1 @@\n", "A".repeat(1_000_000))).unwrap();
        let _ = app.update(Message::ImportPatchPicked(Some(patch)));
        check(
            &app.status_message,
            "Apply Unified Hex patch failed: ",
            "patch error: malformed hunk span 'AAA",
            "AAA' at line 1",
        );
        assert_eq!(app.doc.read_vec(0, app.doc.len() as usize).unwrap(), before);
    }

    #[test]
    fn schema_manager_lists_only_the_user_schemas_the_registry_loaded() {
        // The registry reads at most 16 MiB of schema files from a folder. The schema manager's
        // list used to parse every file again by itself, with no total, at startup, on reload
        // and whenever it was opened, so it listed files the registry had refused.
        const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let schemas_dir = user_schemas_dir(&cfg_dir);
        std::fs::create_dir_all(&schemas_dir).unwrap();
        let schema = |id: &str| {
            format!("name = \"{id}\"\nid = \"{id}\"\n[[fields]]\nname = \"A\"\nkind = \"u8\"\n")
        };
        // Two schemas padded with a comment to the largest size a file may have use up the
        // total, so the small schema after them is refused without being read.
        for id in ["a", "b"] {
            let mut text = schema(id);
            text.push('#');
            text.push_str(&"x".repeat(MAX_FILE_BYTES - text.len() - 1));
            text.push('\n');
            std::fs::write(schemas_dir.join(format!("{id}.toml")), text).unwrap();
        }
        std::fs::write(schemas_dir.join("c.toml"), schema("c")).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir),
            ..LaunchConfig::default()
        });
        let check = |app: &NybbleApp| {
            let ids: Vec<&str> = app
                .installed_schemas
                .iter()
                .map(|e| e.id.as_str())
                .collect();
            assert_eq!(ids, ["a", "b"]);
            assert!(app.schema_registry.find_by_id("b").is_some());
            assert!(app.schema_registry.find_by_id("c").is_none());
            // The refused file is reported once, by the one load that refused it.
            assert_eq!(
                app.schema_load_errors.len(),
                1,
                "{:?}",
                app.schema_load_errors
            );
            let err = &app.schema_load_errors[0];
            assert!(
                err.contains("c.toml") && err.contains("total size limit"),
                "{err}"
            );
        };
        check(&app);
        assert!(
            app.status_message
                .contains("| 2 user schema(s) | 1 user schema warning(s)"),
            "{}",
            app.status_message
        );

        let _ = app.update(Message::ReloadSchemas);
        check(&app);
        assert!(
            app.status_message.contains("schema(s) + ") && app.status_message.contains("c.toml"),
            "{}",
            app.status_message
        );

        // Opening the manager shows what is loaded; it does not parse the folder again.
        let _ = app.update(Message::OpenSchemaManager);
        assert!(app.schema_manager_open);
        check(&app);
    }

    #[test]
    fn adding_a_user_schema_says_when_the_folder_has_no_room_for_it() {
        // The registry reads at most 16 MiB of schema files from the user schema folder, in
        // file-name order. Installing, importing or creating a schema said it was added even when
        // the reload after it refused the new file for that total, or refused a schema that the
        // new file had taken the room of.
        const MAX_FILE_BYTES: usize = 8 * 1024 * 1024;
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let schemas_dir = user_schemas_dir(&cfg_dir);
        std::fs::create_dir_all(&schemas_dir).unwrap();
        let schema = |id: &str| {
            format!("name = \"{id}\"\nid = \"{id}\"\n[[fields]]\nname = \"A\"\nkind = \"u8\"\n")
        };
        // Two schemas padded with a comment to the largest size a file may have fill the folder.
        for id in ["a", "b"] {
            let mut text = schema(id);
            text.push('#');
            text.push_str(&"x".repeat(MAX_FILE_BYTES - text.len() - 1));
            text.push('\n');
            std::fs::write(schemas_dir.join(format!("{id}.toml")), text).unwrap();
        }
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir),
            ..LaunchConfig::default()
        });
        let ids = |app: &NybbleApp| {
            let ids = app.installed_schemas.iter().map(|e| e.id.clone());
            ids.collect::<Vec<_>>()
        };
        assert_eq!(ids(&app), ["a", "b"]);
        let in_folder = |name: &str| schemas_dir.join(name).display().to_string();
        let no_room = "but it did not load: invalid schema: schema files in one directory exceed \
                       the 16 MiB total size limit";

        // A file that comes after them is refused, however it was added.
        let src = dir.path().join("c.toml");
        std::fs::write(&src, schema("c")).unwrap();
        let _ = app.update(Message::InstallSchemaPicked(Some(src)));
        assert_eq!(
            app.status_message,
            format!("Installed schema 'c' -> {}, {no_room}", in_folder("c.toml"))
        );
        let ksy = dir.path().join("c.ksy");
        std::fs::write(&ksy, "meta:\n  id: c_ksy\nseq:\n  - id: a\n    type: u1\n").unwrap();
        let _ = app.update(Message::ImportKsyPicked(Some(ksy)));
        assert_eq!(
            app.status_message,
            format!(
                "Imported .ksy 'C Ksy' (1 fields) -> {}, {no_room}",
                in_folder("c-ksy.toml")
            )
        );
        let _ = app.update(Message::SchemaCreateNameChanged("C starter".to_owned()));
        let _ = app.update(Message::CreateStarterSchemaFromFile);
        assert_eq!(
            app.status_message,
            format!(
                "Created starter schema 'C starter' -> {}, {no_room}",
                in_folder("c-starter.toml")
            )
        );
        assert_eq!(ids(&app), ["a", "b"]);

        // One that comes between them is loaded, in the place of the one after it.
        for added in ["c.toml", "c-ksy.toml", "c-starter.toml"] {
            std::fs::remove_file(schemas_dir.join(added)).unwrap();
        }
        let src = dir.path().join("a0.toml");
        std::fs::write(&src, schema("a0")).unwrap();
        let _ = app.update(Message::InstallSchemaPicked(Some(src)));
        assert_eq!(ids(&app), ["a", "a0"]);
        let refused: Vec<_> = app.schema_load_errors.iter().map(String::as_str).collect();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].starts_with(&in_folder("b.toml")), "{refused:?}");
        let installed = format!("Installed schema 'a0' -> {} (", in_folder("a0.toml"));
        let status = &app.status_message;
        assert!(status.starts_with(&installed), "{status}");
        assert!(
            status.contains("; Reloaded 2 schema(s) + ") && status.contains(" (1 error(s)): "),
            "{status}"
        );
    }

    #[test]
    fn builtin_schemas_parse_with_empty_config_and_are_labelled_as_built_in() {
        use super::ParserChoice;

        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let mut qoi = b"qoif".to_vec();
        qoi.extend_from_slice(&64u32.to_be_bytes());
        qoi.extend_from_slice(&32u32.to_be_bytes());
        qoi.extend_from_slice(&[4, 0, 0xFE, 1, 2, 3, 0, 0, 0, 0, 0, 0, 0, 1]);
        let first = dir.path().join("first.qoi");
        let second = dir.path().join("second.qoi");
        std::fs::write(&first, &qoi).unwrap();
        std::fs::write(&second, &qoi).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![first, second],
            bytes_per_row: Some(16),
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        // The Structure header label of the parse that `spawn_parse_task` runs.
        let structure_label = |app: &NybbleApp| (app.structure_parse_job())().format_label;
        let choices = |app: &NybbleApp| {
            ParserChoice::choices_with_schemas(&app.schema_registry, &app.builtin_schemas)
        };
        assert_eq!(structure_label(&app), "QOI Image · built-in schema");
        let qoi_choice = choices(&app)
            .into_iter()
            .find(|c| matches!(c, ParserChoice::Schema { id, .. } if id == "qoi"))
            .unwrap();
        assert_eq!(qoi_choice.to_string(), "Built-in schema: QOI Image");

        // Choosing the built-in from the parser list keeps it marked as built-in. Do it in
        // both tabs, so that the reload below finds it in the active and in a background tab.
        for next_tab in [1, 0] {
            let _ = app.update(Message::SelectParser(qoi_choice.clone()));
            assert_eq!(structure_label(&app), "QOI Image · built-in schema");
            assert_eq!(app.selected_parser_choice(), qoi_choice);
            let _ = app.update(Message::SwitchTab(next_tab));
        }

        // A user schema with the same id replaces the built-in after a reload, including
        // where the built-in had been chosen from the parser list.
        let schemas_dir = user_schemas_dir(&cfg_dir);
        std::fs::create_dir_all(&schemas_dir).unwrap();
        let user_qoi = schemas_dir.join("qoi.toml");
        std::fs::write(
            &user_qoi,
            "name = \"My QOI\"\nid = \"qoi\"\n[[magics]]\noffset = 0\nhex = \"71 6F 69 66\"\n[[fields]]\nname = \"Magic\"\nkind = \"u32\"\n",
        )
        .unwrap();
        let _ = app.update(Message::ReloadSchemas);
        let builtin_count = crate::builtin_schemas::BUILTIN_SCHEMAS.len() - 1;
        assert!(
            app.status_message
                .contains(&format!("Reloaded 1 schema(s) + {builtin_count} built-in")),
            "{}",
            app.status_message
        );
        for next_tab in [1, 0] {
            assert_eq!(structure_label(&app), "My QOI");
            let selected = app.selected_parser_choice();
            assert_eq!(selected.to_string(), "Schema: My QOI");
            assert!(choices(&app).contains(&selected));
            let _ = app.update(Message::SwitchTab(next_tab));
        }
        let labels: Vec<String> = choices(&app).iter().map(ToString::to_string).collect();
        assert!(
            labels.contains(&"Built-in schema: Windows Bitmap (BMP)".to_owned()),
            "{labels:?}"
        );
        // User schemas are listed before the built-ins they rank above.
        let user_pos = labels.iter().position(|l| l == "Schema: My QOI").unwrap();
        let first_builtin = labels
            .iter()
            .position(|l| l.starts_with("Built-in schema:"))
            .unwrap();
        assert!(user_pos < first_builtin);

        // Without the user schema the built-in comes back for the chosen parser.
        std::fs::remove_file(&user_qoi).unwrap();
        let _ = app.update(Message::ReloadSchemas);
        assert_eq!(structure_label(&app), "QOI Image · built-in schema");
        assert_eq!(app.selected_parser_choice(), qoi_choice);
    }

    #[test]
    fn reload_falls_back_to_auto_detect_when_a_listed_schema_is_gone() {
        use super::ParserChoice;

        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let arg_dir = dir.path().join("arg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::create_dir_all(&arg_dir).unwrap();
        let team = arg_dir.join("team.toml");
        std::fs::write(
            &team,
            "name = \"Team QOI\"\nid = \"team-qoi\"\n[[magics]]\noffset = 0\nhex = \"71 6F 69 66\"\n[[fields]]\nname = \"Magic\"\nkind = \"u32\"\n",
        )
        .unwrap();
        let qoi_path = dir.path().join("a.qoi");
        let mut qoi = b"qoif".to_vec();
        qoi.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 1, 4, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
        std::fs::write(&qoi_path, qoi).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![qoi_path],
            schema: Some(arg_dir),
            config_dir: Some(cfg_dir),
            ..LaunchConfig::default()
        });
        // The --schema dir schema is matched before the built-in QOI schema.
        assert_eq!((app.structure_parse_job())().format_label, "Team QOI");
        let team_choice = ParserChoice::Schema {
            id: "team-qoi".to_owned(),
            name: "Team QOI".to_owned(),
            builtin: false,
        };
        let _ = app.update(Message::SelectParser(team_choice.clone()));
        assert_eq!(app.selected_parser_choice(), team_choice);

        std::fs::remove_file(&team).unwrap();
        let _ = app.update(Message::ReloadSchemas);
        assert!(app.explicit_schema.is_none());
        assert_eq!(app.selected_parser_choice(), ParserChoice::Auto);
        assert_eq!(
            (app.structure_parse_job())().format_label,
            "QOI Image · built-in schema"
        );
    }

    #[test]
    fn multi_file_tabs_preserve_independent_state_and_guard_dirty_close() {
        let dir = tempdir().unwrap();
        let file_a = dir.path().join("alpha.bin");
        let file_b = dir.path().join("beta.bin");
        std::fs::write(&file_a, b"ALPHA_0001_DATA").unwrap();
        std::fs::write(&file_b, b"BETA_0002_PAYLOAD").unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file_a.clone(), file_b.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.tab_count(), 2);
        assert_eq!(app.active_tab_index(), 0);
        assert!(app.title().contains("(1/2)"));

        // Edit tab 0 (alpha), move cursor to 4, add bookmark
        app.cursor = 4;
        let _ = app.update(Message::BookmarkInputChanged("AlphaMark".to_owned()));
        let _ = app.update(Message::AddBookmark);
        let _ = app.update(Message::ClipboardPaste(Some("FF".to_owned())));
        assert!(app.doc.is_dirty());

        // Switch to tab 1 (beta): clean, cursor 0, independent bookmarks
        let _ = app.update(Message::NextTab);
        assert_eq!(app.active_tab_index(), 1);
        assert_eq!(app.cursor, 0);
        assert!(!app.doc.is_dirty());
        assert!(app.bookmarks.is_empty());
        assert!(app.title().contains("beta.bin"));

        // Window close while tab 0 is dirty switches back to dirty tab 0 and sets CloseWindow confirm
        let win = window::Id::unique();
        let _ = app.update(Message::WindowEvent(win, window::Event::CloseRequested));
        assert_eq!(app.active_tab_index(), 0);
        assert!(matches!(
            app.pending_confirm,
            Some(super::PendingAction::CloseWindow(_))
        ));
        let _ = app.update(Message::ConfirmCancel);
        assert!(app.pending_confirm.is_none());

        // Switch back to tab 1 and request closing dirty tab 0
        let _ = app.update(Message::NextTab);
        assert_eq!(app.active_tab_index(), 1);
        let _ = app.update(Message::RequestCloseTab(0));
        assert_eq!(app.active_tab_index(), 0);
        assert!(matches!(
            app.pending_confirm,
            Some(super::PendingAction::CloseTab(0))
        ));

        // Discard closes tab 0 cleanly, leaving beta.bin as the single tab
        let _ = app.update(Message::ConfirmDiscardAndContinue);
        assert_eq!(app.tab_count(), 1);
        assert_eq!(app.doc.path(), Some(file_b.as_path()));
        assert_eq!(app.doc.read_vec(0, 4).unwrap(), b"BETA");
    }

    #[test]
    fn protobuf_format_override_parses_and_resets_to_auto() {
        let dir = tempdir().unwrap();
        let pb_path = dir.path().join("frame.pb");
        std::fs::write(&pb_path, [0x08, 0x2A, 0x12, 0x03, b'o', b'k', b'!']).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![pb_path],
            bytes_per_row: Some(16),
            format: Some(nybble_formats::FormatKind::Protobuf),
            ..LaunchConfig::default()
        });
        let parsed = parse_document_for_state(
            &app.doc,
            app.explicit_format,
            app.explicit_schema.as_deref(),
            &app.schema_registry,
        );
        let _ = app.update(Message::ParsedCompleted(app.parse_gen, parsed));
        assert_eq!(app.parsed.format_label, "Protobuf");
        assert_eq!(app.parsed.roots.len(), 2);

        // Switching back to Auto restores Raw (since Protobuf never auto-sniffs)
        let _ = app.update(Message::ClearExplicitSchema);
        assert!(app.explicit_format.is_none());
        let parsed_auto = parse_document_for_state(
            &app.doc,
            app.explicit_format,
            app.explicit_schema.as_deref(),
            &app.schema_registry,
        );
        let _ = app.update(Message::ParsedCompleted(app.parse_gen, parsed_auto));
        assert_eq!(app.parsed.format_label, "Raw");
    }

    #[test]
    fn three_tab_switching_preserves_exact_order_and_clean_inactive_close_keeps_focus() {
        let dir = tempdir().unwrap();
        let file_a = dir.path().join("a.bin");
        let file_b = dir.path().join("b.bin");
        let file_c = dir.path().join("c.bin");
        std::fs::write(&file_a, b"AAAA").unwrap();
        std::fs::write(&file_b, b"BBBB").unwrap();
        std::fs::write(&file_c, b"CCCC").unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file_a, file_b, file_c],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let names = |a: &NybbleApp| -> Vec<String> {
            (0..a.tab_count()).map(|i| a.tab_header_info(i).0).collect()
        };
        assert_eq!(names(&app), vec!["a.bin", "b.bin", "c.bin"]);

        let _ = app.update(Message::SwitchTab(2));
        assert_eq!(app.active_tab_index(), 2);
        assert_eq!(names(&app), vec!["a.bin", "b.bin", "c.bin"]);

        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.active_tab_index(), 0);
        assert_eq!(names(&app), vec!["a.bin", "b.bin", "c.bin"]);

        let _ = app.update(Message::SwitchTab(1));
        assert_eq!(app.active_tab_index(), 1);
        assert_eq!(names(&app), vec!["a.bin", "b.bin", "c.bin"]);

        let _ = app.update(Message::SwitchTab(2));
        assert_eq!(app.active_tab_index(), 2);
        assert_eq!(names(&app), vec!["a.bin", "b.bin", "c.bin"]);

        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.active_tab_index(), 0);
        assert_eq!(names(&app), vec!["a.bin", "b.bin", "c.bin"]);

        // Closing clean inactive tab 2 (c.bin) keeps focus on tab 0 (a.bin)
        let _ = app.update(Message::RequestCloseTab(2));
        assert_eq!(app.tab_count(), 2);
        assert_eq!(app.active_tab_index(), 0);
        assert_eq!(names(&app), vec!["a.bin", "b.bin"]);
    }

    #[test]
    fn tab_switch_invalidates_inflight_parse_and_reparses_on_return() {
        let dir = tempdir().unwrap();
        let file_a = dir.path().join("a.png");
        let file_b = dir.path().join("b.bin");
        std::fs::write(&file_a, demo_png_bytes()).unwrap();
        std::fs::write(&file_b, b"RAW_DATA").unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file_a, file_b],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert!(app.parse_pending);
        let stale_gen = app.parse_gen;

        // Switch to tab 1 before tab 0's ParsedCompleted arrives
        let _ = app.update(Message::SwitchTab(1));
        assert_eq!(app.active_tab_index(), 1);

        // Stale PNG result from old generation must be ignored while tab 1 is active
        let _ = app.update(Message::ParsedCompleted(
            stale_gen,
            parse_document_for_state(
                &nybble_core::SliceSource::from(demo_png_bytes()),
                None,
                None,
                &app.schema_registry,
            ),
        ));
        assert_eq!(app.parsed.format_label, "Raw");

        // Switch back to tab 0: needs_parse was preserved as true and triggers a fresh parse_pending
        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.active_tab_index(), 0);
        assert!(app.parse_pending);
        assert!(app.parse_gen > stale_gen);
    }

    #[test]
    fn dropdown_menus_toggle_invoke_and_close_on_escape() {
        let mut app = test_app();
        assert_eq!(app.open_menu, None);

        // Open File menu, switch directly to Edit menu, invoke ToggleEditMode -> closes & toggles
        let _ = app.update(Message::ToggleMenu(super::TopMenu::File));
        assert_eq!(app.open_menu, Some(super::TopMenu::File));

        let _ = app.update(Message::ToggleMenu(super::TopMenu::Edit));
        assert_eq!(app.open_menu, Some(super::TopMenu::Edit));

        let _ = app.update(Message::MenuInvoke(Box::new(Message::ToggleEditMode)));
        assert_eq!(app.open_menu, None);
        assert_eq!(app.edit_mode, EditMode::Insert);

        // Open View menu and press Escape: closes menu without clearing selection
        app.selection = Some((0, 3));
        let _ = app.update(Message::ToggleMenu(super::TopMenu::View));
        assert_eq!(app.open_menu, Some(super::TopMenu::View));
        let _ = app.update(key_press(Key::Named(Named::Escape), Modifiers::NONE));
        assert_eq!(app.open_menu, None);
        assert_eq!(app.selection, Some((0, 3)));
    }

    #[test]
    fn toolbar_and_parser_selectors_update_state_and_persist() {
        let dir = tempdir().unwrap();
        let pb_path = dir.path().join("msg.pb");
        std::fs::write(&pb_path, [0x08, 0x2A, 0x12, 0x02, b'o', b'k']).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![pb_path],
            bytes_per_row: Some(16),
            config_dir: Some(dir.path().to_path_buf()),
            ..LaunchConfig::default()
        });

        let _ = app.update(Message::SetTheme(ThemeMode::HighContrast));
        assert_eq!(app.theme_mode, ThemeMode::HighContrast);
        assert_eq!(app.config.theme, ThemeMode::HighContrast);

        let _ = app.update(Message::SetOffsetBase(true));
        assert!(app.grid_config.decimal_offsets);
        assert!(app.config.decimal_offsets);

        let _ = app.update(Message::SetEditMode(EditMode::Insert));
        assert_eq!(app.edit_mode, EditMode::Insert);

        let _ = app.update(Message::SelectParser(super::ParserChoice::Builtin(
            nybble_formats::FormatKind::Protobuf,
        )));
        assert_eq!(
            app.explicit_format,
            Some(nybble_formats::FormatKind::Protobuf)
        );
        let parsed_pb = parse_document_for_state(
            &app.doc,
            app.explicit_format,
            app.explicit_schema.as_deref(),
            &app.schema_registry,
        );
        let _ = app.update(Message::ParsedCompleted(app.parse_gen, parsed_pb));
        assert_eq!(app.parsed.format_label, "Protobuf");

        let _ = app.update(Message::SelectParser(super::ParserChoice::Auto));
        assert_eq!(app.explicit_format, None);
        assert!(app.explicit_schema.is_none());
    }

    #[test]
    fn inspector_bit_toggles_and_rich_types_roundtrip_with_single_undo() {
        let mut app = test_app();
        app.doc = nybble_core::Document::from_bytes(vec![0u8; 32], false);
        app.cursor = 0;

        // Toggle bit 3 -> 0x08, then undo
        let _ = app.update(Message::ToggleInspectorBit(3));
        assert_eq!(app.doc.read_vec(0, 1).unwrap(), vec![0x08]);
        let _ = app.update(Message::Undo);
        assert_eq!(app.doc.read_vec(0, 1).unwrap(), vec![0x00]);

        // Edit UUID (Big-Endian)
        let _ = app.update(Message::ToggleEndianness); // Little -> Big
        let uuid_str = "00112233-4455-6677-8899-aabbccddeeff";
        let _ = app.update(Message::BeginInspectorEdit(
            InspectorField::Uuid,
            String::new(),
        ));
        let _ = app.update(Message::InspectorInputChanged(uuid_str.to_owned()));
        let _ = app.update(Message::CommitInspectorEdit);
        assert_eq!(
            app.doc.read_vec(0, 4).unwrap(),
            vec![0x00, 0x11, 0x22, 0x33]
        );

        // Edit RGBA8 at offset 16
        app.cursor = 16;
        let _ = app.update(Message::BeginInspectorEdit(
            InspectorField::Rgba8,
            String::new(),
        ));
        let _ = app.update(Message::InspectorInputChanged("#11223344".to_owned()));
        let _ = app.update(Message::CommitInspectorEdit);
        assert_eq!(
            app.doc.read_vec(16, 4).unwrap(),
            vec![0x11, 0x22, 0x33, 0x44]
        );

        // Read-only blocks bit toggle
        app.doc.set_read_only(true);
        let _ = app.update(Message::ToggleInspectorBit(0));
        assert_eq!(app.doc.read_vec(16, 1).unwrap(), vec![0x11]);
    }

    #[test]
    fn transform_bar_fill_insert_xor_and_swap32_single_undo() {
        let mut app = test_app();
        app.doc =
            nybble_core::Document::from_bytes(vec![0x10, 0x20, 0x30, 0x40, 0x50, 0x60], false);
        app.selection = Some((1, 4));

        // Fill selection with AA BB
        let _ = app.update(Message::FillPatternInputChanged("AA BB".to_owned()));
        let _ = app.update(Message::ApplyFillOrInsert);
        assert_eq!(
            app.doc.read_vec(0, 6).unwrap(),
            vec![0x10, 0xAA, 0xBB, 0xAA, 0xBB, 0x60]
        );

        // XOR repeating key FF 0F
        let _ = app.update(Message::SetTransformChoice(super::TransformChoice::Xor));
        let _ = app.update(Message::TransformParamChanged("FF 0F".to_owned()));
        let _ = app.update(Message::ApplyTransform);
        assert_eq!(
            app.doc.read_vec(0, 6).unwrap(),
            vec![0x10, 0x55, 0xB4, 0x55, 0xB4, 0x60]
        );
        let _ = app.update(Message::Undo);
        assert_eq!(
            app.doc.read_vec(0, 6).unwrap(),
            vec![0x10, 0xAA, 0xBB, 0xAA, 0xBB, 0x60]
        );

        // Re-select 1..=4 and Swap32
        app.selection = Some((1, 4));
        let _ = app.update(Message::SetTransformChoice(super::TransformChoice::Swap32));
        let _ = app.update(Message::ApplyTransform);
        assert_eq!(
            app.doc.read_vec(0, 6).unwrap(),
            vec![0x10, 0xBB, 0xAA, 0xBB, 0xAA, 0x60]
        );

        // Insert 3 incrementing bytes at cursor 0
        app.cursor = 0;
        let _ = app.update(Message::SetFillMode(super::FillModeChoice::InsertBlock));
        let _ = app.update(Message::ToggleFillPatternKind); // Hex -> Incrementing
        let _ = app.update(Message::FillPatternInputChanged("1, 2".to_owned()));
        let _ = app.update(Message::FillCountInputChanged("3".to_owned()));
        let _ = app.update(Message::ApplyFillOrInsert);
        assert_eq!(app.doc.read_vec(0, 4).unwrap(), vec![1, 3, 5, 0x10]);
        let _ = app.update(Message::Undo);
        assert_eq!(app.doc.read_vec(0, 2).unwrap(), vec![0x10, 0xBB]);
    }

    #[test]
    fn extended_stats_and_custom_crc_bar_compute_cleanly() {
        let mut app = test_app();
        app.doc = nybble_core::Document::from_bytes(b"123456789".to_vec(), false);
        app.selection = Some((0, 8));
        let _ = app.refresh_selection_stats();
        let (_, _, _, stats) = app.selection_stats.as_ref().unwrap();
        assert_eq!(stats.crc32, 0xCBF4_3926);
        assert_eq!(stats.crc32c, 0xE306_9283);
        assert_eq!(stats.crc16_ccitt, 0x29B1);
        assert_eq!(stats.md5_hex(), "25f9e794323b453885f5181f1b624d0b");
        assert_eq!(stats.md5, nybble_core::md5_bytes(b"123456789"));

        let _ = app.update(Message::SelectCrcPreset(super::CrcPresetChoice::Crc16Ibm));
        assert_eq!(app.crc_width, "16");
        let _ = app.update(Message::CustomCrcComputed {
            generation: app.op_gen,
            revision: app.doc.edit_epoch(),
            width: 16,
            result: Ok(0xBB3D),
        });
        assert_eq!(app.crc_result.as_deref(), Some("0xBB3D"));

        // The CRC of bytes that were edited meanwhile is not shown, but its progress ends.
        let _ = app.update(Message::ComputeCustomCrc);
        let revision = app.doc.edit_epoch();
        app.doc.overwrite(0, b"0").unwrap();
        let _ = app.update(Message::CustomCrcComputed {
            generation: app.op_gen,
            revision,
            width: 16,
            result: Ok(0x1234),
        });
        assert_eq!(
            app.status_message,
            "Document changed during the calculation; CRC discarded"
        );
        assert_ne!(app.crc_result.as_deref(), Some("0x1234"));
        assert!(app.active_cancel.is_none() && app.active_progress.is_none());
    }

    #[test]
    fn typed_search_find_all_strings_drawer_and_tab_isolation() {
        let mut app = test_app();
        let mut data = vec![0x00u8; 64];
        data[4..8].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        data[20..26].copy_from_slice(b"Secret");
        let wide: Vec<u8> = "Path"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        data[40..48].copy_from_slice(&wide);
        app.doc = nybble_core::Document::from_bytes(data, false);

        // Cycle SearchMode: Hex -> Utf8 -> Utf16 -> Number(U32) -> Hex
        let _ = app.update(Message::ToggleSearchMode);
        assert_eq!(app.search_mode, super::SearchMode::Utf8);
        let _ = app.update(Message::ToggleSearchMode);
        assert_eq!(app.search_mode, super::SearchMode::Utf16);
        let _ = app.update(Message::SearchInputChanged("path".to_owned()));
        let q_u16 = app.build_search_query().unwrap();
        assert_eq!(q_u16.match_byte_len(), 8);

        let _ = app.update(Message::ToggleSearchMode);
        assert_eq!(
            app.search_mode,
            super::SearchMode::Number(nybble_core::TypedSearchKind::U32)
        );
        let _ = app.update(Message::SearchInputChanged("0x12345678".to_owned()));
        let q_num = app.build_search_query().unwrap();
        assert_eq!(
            q_num,
            nybble_core::SearchQuery::Bytes(0x1234_5678u32.to_le_bytes().to_vec())
        );

        // Complete Find All and jump to match
        let rev = app.doc.edit_epoch();
        let _ = app.update(Message::FindAllCompleted {
            generation: app.op_gen,
            revision: rev,
            results: Ok(vec![nybble_core::SearchMatch { offset: 4, len: 4 }]),
        });
        assert!(app.results_open);
        assert_eq!(app.results_tab, super::ResultsTab::Matches);
        let _ = app.update(Message::JumpResult { offset: 4, len: 4 });
        assert_eq!(app.cursor, 4);
        assert_eq!(app.selection, Some((4, 7)));

        // Complete Strings extraction, filter, and jump
        let _ = app.update(Message::StringsExtracted {
            generation: app.op_gen,
            revision: rev,
            result: Ok((
                vec![
                    nybble_core::ExtractedString {
                        offset: 20,
                        byte_len: 6,
                        encoding: nybble_core::StringEncoding::Ascii,
                        text: "Secret".to_owned(),
                    },
                    nybble_core::ExtractedString {
                        offset: 40,
                        byte_len: 8,
                        encoding: nybble_core::StringEncoding::Utf16Le,
                        text: "Path".to_owned(),
                    },
                ],
                false,
            )),
        });
        assert_eq!(app.results_tab, super::ResultsTab::Strings);
        let _ = app.update(Message::ResultsFilterChanged("sec".to_owned()));
        let _ = app.update(Message::JumpResult { offset: 20, len: 6 });
        assert_eq!(app.cursor, 20);
        assert_eq!(app.selection, Some((20, 25)));

        // Tab isolation: opening a new tab clears active results drawer, switching back restores it
        let dir = tempdir().unwrap();
        let second_path = dir.path().join("second.bin");
        std::fs::write(&second_path, [1, 2, 3, 4]).unwrap();
        let _ = app.open_path_in_new_tab(second_path, false);
        assert!(!app.results_open);
        assert!(app.extracted_strings.is_none());

        let _ = app.update(Message::SwitchTab(0));
        assert!(app.results_open);
        assert_eq!(app.extracted_strings.as_ref().unwrap().0.len(), 2);
    }

    #[test]
    fn byte_grouping_base_address_va_goto_and_tab_isolation() {
        let mut app = test_app();

        // Grouping change updates both grid config and persisted user config
        let _ = app.update(Message::SetByteGroup(4));
        assert_eq!(app.grid_config.byte_group, 4);
        assert_eq!(app.config.byte_group, 4);

        // Apply non-zero virtual base address and jump via @<va>
        let _ = app.update(Message::BaseAddressInputChanged("0x08000000".to_owned()));
        let _ = app.update(Message::ApplyBaseAddress);
        assert_eq!(app.base_address, 0x0800_0000);
        assert_eq!(app.grid_config.base_address, 0x0800_0000);

        let _ = app.update(Message::GoToInputChanged("@0x08000010".to_owned()));
        let _ = app.update(Message::SubmitGoTo);
        assert_eq!(app.cursor, 0x10);
        assert!(app.status_message.contains("VA 0x8000010"));

        // Out-of-range virtual address below base address is rejected cleanly
        let _ = app.update(Message::GoToInputChanged("@0x100".to_owned()));
        let _ = app.update(Message::SubmitGoTo);
        assert_eq!(app.cursor, 0x10);
        assert!(app.status_message.contains("Go-To error:"));

        // Opening another tab resets active base address while keeping tab 0's rebased VA
        let dir = tempdir().unwrap();
        let second_path = dir.path().join("other.bin");
        std::fs::write(&second_path, [0xAAu8; 32]).unwrap();
        let _ = app.open_path_in_new_tab(second_path, false);
        assert_eq!(app.base_address, 0);
        assert_eq!(app.grid_config.base_address, 0);

        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.base_address, 0x0800_0000);
        assert_eq!(app.grid_config.base_address, 0x0800_0000);

        let _ = app.update(Message::ResetBaseAddress);
        assert_eq!(app.base_address, 0);
        assert_eq!(app.grid_config.base_address, 0);
    }

    #[test]
    fn minimap_generation_filtering_and_tab_persistence() {
        let mut app = test_app();
        assert!(app.minimap_gen > 0);
        let rev = app.doc.edit_epoch();

        let sample = vec![
            nybble_core::MinimapBucket {
                entropy: 5.5,
                zero_ratio: 0.05,
                ascii_ratio: 0.75,
            };
            8
        ];

        // Stale generation and stale revision must both be ignored
        let _ = app.update(Message::MinimapComputed {
            generation: app.minimap_gen.saturating_sub(1),
            revision: rev,
            buckets: Ok(sample.clone()),
        });
        assert!(app.minimap_buckets.is_empty());

        let _ = app.update(Message::MinimapComputed {
            generation: app.minimap_gen,
            revision: rev.saturating_add(7),
            buckets: Ok(sample.clone()),
        });
        assert!(app.minimap_buckets.is_empty());

        // Matching generation + revision populates minimap profile
        let _ = app.update(Message::MinimapComputed {
            generation: app.minimap_gen,
            revision: rev,
            buckets: Ok(sample),
        });
        assert_eq!(app.minimap_buckets.len(), 8);

        // Tab isolation preserves per-tab minimap buckets across switches
        let dir = tempdir().unwrap();
        let tab2 = dir.path().join("tab2.bin");
        std::fs::write(&tab2, [1u8, 2, 3, 4]).unwrap();
        let _ = app.open_path_in_new_tab(tab2, false);
        assert!(app.minimap_buckets.is_empty());

        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.minimap_buckets.len(), 8);
    }

    #[test]
    fn insert_file_and_save_selection_roundtrip() {
        let dir = tempdir().unwrap();
        let payload_path = dir.path().join("payload.bin");
        std::fs::write(&payload_path, b"INSERT").unwrap();

        // Read-only buffer blocks file insert
        let (mut ro_app, _) = NybbleApp::boot(LaunchConfig {
            read_only: true,
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let ro_orig_len = ro_app.doc.len();
        let _ = ro_app.update(Message::InsertFilePicked(Some(payload_path.clone())));
        assert_eq!(ro_app.doc.len(), ro_orig_len);
        assert!(ro_app.status_message.contains("Read-only mode"));

        // Writable insert at cursor + single-step Undo roundtrip
        let mut app = test_app();
        let orig_bytes = app.doc.read_vec(0, app.doc.len() as usize).unwrap();
        let _ = app.update(Message::GoToInputChanged("4".to_owned()));
        let _ = app.update(Message::SubmitGoTo);
        let _ = app.update(Message::InsertFilePicked(Some(payload_path)));

        assert_eq!(app.doc.len(), (orig_bytes.len() + 6) as u64);
        assert_eq!(app.doc.read_vec(4, 6).unwrap(), b"INSERT");
        assert_eq!(app.selection, Some((4, 9)));

        let _ = app.update(Message::Undo);
        assert_eq!(
            app.doc.read_vec(0, app.doc.len() as usize).unwrap(),
            orig_bytes
        );

        // Save selection snapshot atomically to disk and record completion status
        let slice_dest = dir.path().join("png_sig.bin");
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let written = app
            .doc
            .snapshot()
            .write_range_atomic_to_path(0, 7, &slice_dest, &cancel, |_| {})
            .unwrap();
        assert_eq!(written, 8);
        assert_eq!(std::fs::read(&slice_dest).unwrap(), &orig_bytes[0..8]);

        let op_generation = app.op_gen.saturating_add(1);
        app.op_gen = op_generation;
        let _ = app.update(Message::SaveSelectionCompleted {
            generation: op_generation,
            path: slice_dest.clone(),
            result: Ok(written),
        });
        assert!(app.status_message.contains("Saved 8 B selection"));
    }

    #[test]
    fn structure_tree_two_way_edit_and_checksum_repair() {
        let dir = tempdir().unwrap();
        let schema_path = dir.path().join("custom_pkt.toml");
        let bin_path = dir.path().join("pkt.bin");

        let schema_toml = r#"
id = "custom-pkt"
name = "Custom Packet"
endian = "little"

[[fields]]
name = "tag"
kind = "ascii"
len = 4

[[fields]]
name = "version"
kind = "u16"

[[fields]]
name = "crc"
kind = "u32"
verify = { algo = "crc32", start = 0, len = 6 }
"#;
        std::fs::write(&schema_path, schema_toml).unwrap();

        let mut buf = Vec::new();
        buf.extend_from_slice(b"NYBL");
        buf.extend_from_slice(&1u16.to_le_bytes());
        buf.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        std::fs::write(&bin_path, &buf).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![bin_path],
            schema: Some(schema_path),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });

        let sync_parse = |app: &mut NybbleApp| {
            let snap = app.doc.snapshot();
            let parsed = parse_document_for_state(
                &snap,
                app.explicit_format,
                app.explicit_schema.as_deref(),
                &app.schema_registry,
            );
            let _ = app.update(Message::ParsedCompleted(app.parse_gen, parsed));
        };
        sync_parse(&mut app);

        let version_node = app
            .parsed
            .roots
            .iter()
            .find(|n| n.name == "version")
            .unwrap()
            .clone();
        let version_hint = version_node.edit_hint.clone().expect("editable u16 field");

        // Edit u16 field via Structure Tree -> Undo -> Redo
        let _ = app.update(Message::BeginNodeEdit {
            node_id: version_node.id,
            offset: version_node.offset,
            len: version_node.length,
            hint: version_hint,
        });
        let _ = app.update(Message::NodeEditInputChanged("42".to_owned()));
        let _ = app.update(Message::CommitNodeEdit);
        assert!(app.node_edit.is_none());
        assert_eq!(app.doc.read_vec(4, 2).unwrap(), 42u16.to_le_bytes());

        let _ = app.update(Message::Undo);
        assert_eq!(app.doc.read_vec(4, 2).unwrap(), 1u16.to_le_bytes());
        let _ = app.update(Message::Redo);
        assert_eq!(app.doc.read_vec(4, 2).unwrap(), 42u16.to_le_bytes());

        // Fixed-width string field rejects overflow and zero-pads shorter strings
        sync_parse(&mut app);
        let tag_node = app
            .parsed
            .roots
            .iter()
            .find(|n| n.name == "tag")
            .unwrap()
            .clone();
        let tag_hint = tag_node.edit_hint.clone().expect("editable ascii field");
        let _ = app.update(Message::BeginNodeEdit {
            node_id: tag_node.id,
            offset: tag_node.offset,
            len: tag_node.length,
            hint: tag_hint,
        });
        let _ = app.update(Message::NodeEditInputChanged("TOOLONG".to_owned()));
        let _ = app.update(Message::CommitNodeEdit);
        assert!(app.status_message.contains("exceeds fixed"));
        assert_eq!(app.doc.read_vec(0, 4).unwrap(), b"NYBL");

        let _ = app.update(Message::NodeEditInputChanged("AB".to_owned()));
        let _ = app.update(Message::CommitNodeEdit);
        assert_eq!(app.doc.read_vec(0, 4).unwrap(), b"AB\0\0");

        // Checksum mismatch offers Fix button -> one-click repair makes CRC verify [OK]
        sync_parse(&mut app);
        let crc_node = app
            .parsed
            .roots
            .iter()
            .find(|n| n.name == "crc")
            .unwrap()
            .clone();
        assert!(crc_node.summary.contains("[MISMATCH expected"));
        let repair = crc_node
            .repair_bytes
            .clone()
            .expect("mismatching checksum should offer repair_bytes");

        let _ = app.update(Message::ApplyNodeRepair {
            offset: crc_node.offset,
            bytes: repair,
            label: crc_node.name.clone(),
        });
        assert!(app.status_message.contains("Repaired checksum"));

        sync_parse(&mut app);
        let crc_after = app.parsed.roots.iter().find(|n| n.name == "crc").unwrap();
        assert!(crc_after.summary.contains("[OK]"));
        assert!(crc_after.repair_bytes.is_none());
    }

    #[test]
    fn p0_p1_gui_sweep_regressions() {
        // 1. --offset @<va> with --base-address in boot()
        let dir = tempdir().unwrap();
        let file1 = dir.path().join("boot_va.bin");
        std::fs::write(&file1, vec![0xAAu8; 64]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file1.clone()],
            offset: Some("@0x08000018".to_owned()),
            base_address: 0x0800_0000,
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.cursor, 0x18);
        assert_eq!(app.base_address, 0x0800_0000);

        // 2. Results filter focus blocks hex typing / Backspace from mutating buffer, Escape clears it
        let before_byte = app.doc.read_vec(0x18, 1).unwrap()[0];
        let _ = app.update(Message::ResultsFilterChanged("abc".to_owned()));
        assert!(app.results_filter_focused);
        let _ = app.update(Message::KeyboardEvent(keyboard::Event::KeyPressed {
            key: Key::Character("f".into()),
            modified_key: Key::Character("f".into()),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::KeyF),
            location: Location::Standard,
            modifiers: Modifiers::NONE,
            text: Some("f".into()),
            repeat: false,
        }));
        assert_eq!(app.doc.read_vec(0x18, 1).unwrap()[0], before_byte);
        let _ = app.update(key_press(Key::Named(Named::Escape), Modifiers::NONE));
        assert!(!app.results_filter_focused);

        // 3. CancelActiveOp bumps op_gen, stats_gen, minimap_gen, diff_gen
        let op_g = app.op_gen;
        let stats_g = app.stats_gen;
        let mini_g = app.minimap_gen;
        let _ = app.update(Message::CancelActiveOp);
        assert!(app.op_gen > op_g);
        assert!(app.stats_gen > stats_g);
        assert!(app.minimap_gen > mini_g);

        // 4. Edits clear stale find_results, extracted_strings, crc_result, and node_edit
        app.find_results = Some(vec![
            nybble_core::SearchMatch { offset: 0, len: 2 },
            nybble_core::SearchMatch { offset: 2, len: 2 },
        ]);
        app.extracted_strings = Some((Vec::new(), false));
        app.crc_result = Some("0xDEAD".to_owned());
        app.node_edit = Some(super::ActiveNodeEdit {
            node_id: 99,
            offset: 0,
            len: 2,
            hint: nybble_formats::NodeEditHint {
                field: InspectorField::U16,
                endian: Endianness::Little,
                seed: "0".to_owned(),
            },
            input: "1".to_owned(),
        });
        let _ = app.update(Message::ToggleInspectorBit(0));
        assert!(app.find_results.is_none());
        assert!(app.extracted_strings.is_none());
        assert!(app.crc_result.is_none());
        assert!(app.node_edit.is_none());

        // ParsedCompleted also clears any active node_edit
        app.node_edit = Some(super::ActiveNodeEdit {
            node_id: 1,
            offset: 0,
            len: 1,
            hint: nybble_formats::NodeEditHint {
                field: InspectorField::U8,
                endian: Endianness::Little,
                seed: "0".to_owned(),
            },
            input: "0".to_owned(),
        });
        let parsed_empty = nybble_formats::ParsedDocument::empty();
        let _ = app.update(Message::ParsedCompleted(app.parse_gen, parsed_empty));
        assert!(app.node_edit.is_none());

        // 5. minimap_pending survives tab switch + base_address_input stays synced
        let sample = vec![
            nybble_core::MinimapBucket {
                entropy: 2.0,
                zero_ratio: 0.2,
                ascii_ratio: 0.3,
            };
            4
        ];
        app.minimap_buckets = sample;
        app.minimap_pending = true; // edit-in-progress before switch
        let file2 = dir.path().join("other.bin");
        std::fs::write(&file2, vec![0xBBu8; 32]).unwrap();
        let _ = app.open_path_in_new_tab(file2, false);
        assert_eq!(app.base_address, 0);
        assert_eq!(app.base_address_input, "0x0");
        assert!(app.minimap_buckets.is_empty());
        assert!(app.minimap_pending);

        let before_switch_mini = app.minimap_gen;
        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.base_address, 0x0800_0000);
        assert_eq!(app.base_address_input, "0x8000000");
        assert!(app.minimap_pending);
        assert!(app.minimap_gen > before_switch_mini);

        // 6. load_file_now failure preserves existing document & base_address
        let _ = app.update(Message::AddBookmark);
        assert_eq!(app.bookmarks.len(), 1);
        let _ = app.load_file_now(dir.path().join("does_not_exist.bin"), false);
        assert_eq!(app.base_address, 0x0800_0000);
        assert_eq!(app.bookmarks.len(), 1);
        assert!(app.status_message.contains("Open failed:"));

        // 7. Cmd+Shift+T on read-only doc sets RO status rather than opening new-tab dialog
        let (mut ro_app, _) = NybbleApp::boot(LaunchConfig {
            read_only: true,
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let _ = ro_app.update(key_press(
            Key::Character("t".into()),
            Modifiers::COMMAND | Modifiers::SHIFT,
        ));
        assert!(ro_app.status_message.contains("Read-only mode"));
    }

    #[test]
    fn p2_persistent_colored_range_bookmarks_and_workspace_roundtrip() {
        use crate::hex_grid::BookmarkColor;
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let file_a = dir.path().join("alpha.bin");
        let file_b = dir.path().join("beta.bin");
        std::fs::write(&file_a, (0..128u8).collect::<Vec<u8>>()).unwrap();
        std::fs::write(&file_b, vec![0xCCu8; 96]).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file_a.clone(), file_b.clone()],
            config_dir: Some(cfg_dir.clone()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.tab_count(), 2);

        // Select a 6-byte range, pick Blue tag, and save bookmark
        app.cursor = 16;
        app.selection = Some((16, 21));
        app.selection_anchor = Some(16);
        let _ = app.update(Message::SetBookmarkColor(BookmarkColor::Blue));
        let _ = app.update(Message::BookmarkInputChanged("HeaderSig".to_owned()));
        let _ = app.update(Message::AddBookmark);
        assert_eq!(app.bookmarks.len(), 1);
        assert_eq!(app.bookmarks[0].offset, 16);
        assert_eq!(app.bookmarks[0].length, 6);
        assert_eq!(app.bookmarks[0].color, BookmarkColor::Blue);
        assert_eq!(app.bookmarks[0].label, "HeaderSig");

        // Jump moves cursor AND restores range selection
        app.cursor = 0;
        app.selection = None;
        let _ = app.update(Message::JumpBookmark(16));
        assert_eq!(app.cursor, 16);
        assert_eq!(app.selection, Some((16, 21)));

        // Configure tab 1 (file_b) state & switch active tab to 1 before saving workspace
        let _ = app.update(Message::SwitchTab(1));
        app.cursor = 44;
        app.top_row = 2;
        app.base_address = 0x1000;
        let ws_path = dir.path().join("session.nybble-workspace.toml");
        let ws = app.build_workspace_file();
        ws.save_to_path(&ws_path).unwrap();

        // Reload in a brand-new NybbleApp instance via LaunchConfig::workspace
        let (mut reloaded, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir.clone()),
            workspace: Some(ws_path),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(reloaded.tab_count(), 2);
        assert_eq!(reloaded.active_tab_index(), 1);
        assert_eq!(reloaded.cursor, 44);
        assert_eq!(reloaded.base_address, 0x1000);

        // Switch back to tab 0 -> persisted colored range bookmark loaded automatically
        let _ = reloaded.update(Message::SwitchTab(0));
        assert_eq!(reloaded.bookmarks.len(), 1);
        assert_eq!(reloaded.bookmarks[0].offset, 16);
        assert_eq!(reloaded.bookmarks[0].length, 6);
        assert_eq!(reloaded.bookmarks[0].color, BookmarkColor::Blue);

        // Removing bookmark updates disk store too
        let _ = reloaded.update(Message::RemoveBookmark(16));
        assert!(reloaded.bookmarks.is_empty());
        let (reloaded2, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file_a],
            config_dir: Some(cfg_dir),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert!(reloaded2.bookmarks.is_empty());
    }

    #[test]
    fn p2_diff_hunks_drawer_jump_and_merge_to_left_with_undo() {
        let dir = tempdir().unwrap();
        let left_path = dir.path().join("left.bin");
        let right_path = dir.path().join("right.bin");

        let mut left = vec![0x11u8; 64];
        let mut right = vec![0x11u8; 64];
        left[8..12].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        right[8..12].copy_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);
        right[40..44].copy_from_slice(&[0x01, 0x02, 0x03, 0x04]);

        std::fs::write(&left_path, &left).unwrap();
        std::fs::write(&right_path, &right).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![left_path],
            bytes_per_row: Some(16),
            diff: Some(right_path),
            ..LaunchConfig::default()
        });
        let diff_res = nybble_core::diff_sources(
            &app.doc.snapshot(),
            &app.diff.as_ref().unwrap().right_doc.snapshot(),
            nybble_core::DiffOptions::default(),
            &std::sync::atomic::AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        assert_eq!(diff_res.hunks.len(), 2);
        let diff_gen = app.diff.as_ref().unwrap().diff_gen;
        let _ = app.update(Message::DiffCompleted {
            generation: diff_gen,
            result: Ok(diff_res),
        });

        let _ = app.update(Message::ToggleDiffHunksDrawer);
        assert!(app.diff.as_ref().unwrap().hunks_drawer_open);

        let _ = app.update(Message::DiffJumpHunk(1));
        assert_eq!(app.diff.as_ref().unwrap().active_hunk, Some(1));
        assert_eq!(app.cursor, 40);

        let _ = app.update(Message::DiffMergeHunkToLeft(0));
        assert_eq!(
            app.doc.read_vec(8, 4).unwrap(),
            vec![0xDE, 0xAD, 0xBE, 0xEF]
        );
        // Single Undo restores original left bytes
        let _ = app.update(Message::Undo);
        assert_eq!(
            app.doc.read_vec(8, 4).unwrap(),
            vec![0xAA, 0xBB, 0xCC, 0xDD]
        );
    }

    #[test]
    fn p2_split_view_independent_viewport_and_tab_isolation() {
        let dir = tempdir().unwrap();
        let file1 = dir.path().join("one.bin");
        let file2 = dir.path().join("two.bin");
        std::fs::write(&file1, (0..=255u8).cycle().take(2048).collect::<Vec<u8>>()).unwrap();
        std::fs::write(&file2, vec![0x55u8; 256]).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file1, file2],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        app.cursor = 4;
        app.top_row = 0;

        let _ = app.update(Message::ToggleSplitView);
        assert!(app.split.is_some());

        // Independent scroll in split pane does not move primary cursor/top_row
        let _ = app.update(Message::SplitScrollbarMoved(20));
        assert_eq!(app.top_row, 0);
        assert_eq!(app.cursor, 4);
        assert_eq!(app.split.as_ref().unwrap().top_row, 20);

        // Live edit in primary updates document and keeps split state intact
        let before_split_id = app.split.as_ref().unwrap().rendered_grid.handle.id();
        let _ = app.doc.write_byte(320, 0x99, EditMode::Overwrite);
        app.refresh_grid();
        assert_ne!(
            app.split.as_ref().unwrap().rendered_grid.handle.id(),
            before_split_id
        );
        assert_eq!(app.split.as_ref().unwrap().top_row, 20);

        // Tab switch isolates SplitPane per tab
        let _ = app.update(Message::SwitchTab(1));
        assert!(app.split.is_none());
        let _ = app.update(Message::SwitchTab(0));
        assert!(app.split.is_some());
        assert_eq!(app.split.as_ref().unwrap().top_row, 20);
    }

    #[test]
    fn p2_smart_paste_formats_and_text_encoding_persistence() {
        use crate::hex_grid::TextEncoding;
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let path = dir.path().join("buf.bin");
        std::fs::write(&path, vec![0x00u8; 64]).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            config_dir: Some(cfg_dir.clone()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });

        // Intel HEX paste
        app.cursor = 0;
        let _ = app.handle_clipboard_paste(Some(":04000000DEADBEEFC4\n:00000001FF".to_owned()));
        assert_eq!(
            app.doc.read_vec(0, 4).unwrap(),
            vec![0xDE, 0xAD, 0xBE, 0xEF]
        );

        // Python bytes literal paste
        app.cursor = 8;
        let _ = app.handle_clipboard_paste(Some(r#"b"\xca\xfe\xba\xbe""#.to_owned()));
        assert_eq!(
            app.doc.read_vec(8, 4).unwrap(),
            vec![0xCA, 0xFE, 0xBA, 0xBE]
        );

        // Base64 paste
        app.cursor = 16;
        let _ = app.handle_clipboard_paste(Some("SGVsbG8=".to_owned()));
        assert_eq!(&app.doc.read_vec(16, 5).unwrap(), b"Hello");

        // Motorola S-Record paste
        app.cursor = 24;
        let _ = app.handle_clipboard_paste(Some("S107000012345678E4\nS9030000FC".to_owned()));
        assert_eq!(
            app.doc.read_vec(24, 4).unwrap(),
            vec![0x12, 0x34, 0x56, 0x78]
        );

        // TextEncoding persists via AppConfig
        let _ = app.update(Message::SetTextEncoding(TextEncoding::Ebcdic));
        assert_eq!(app.grid_config.text_encoding, TextEncoding::Ebcdic);

        let (reloaded, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path],
            config_dir: Some(cfg_dir),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(reloaded.grid_config.text_encoding, TextEncoding::Ebcdic);
    }

    #[test]
    fn p2_sweep_gui_workspace_bookmarks_diff_and_split_edge_cases() {
        use crate::hex_grid::BookmarkColor;
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let file_a = dir.path().join("a.bin");
        let file_b = dir.path().join("b.pb");
        let file_r = dir.path().join("right.bin");
        std::fs::write(&file_a, vec![0xAAu8; 2048]).unwrap();
        std::fs::write(&file_b, [0x08u8, 0x2A, 0x12, 0x03, b'o', b'k', b'!']).unwrap();
        std::fs::write(&file_r, vec![0xBBu8; 2048]).unwrap();

        // 1. AddBookmark on empty doc rejected cleanly; forward selection default label uses range start (not cursor)
        let (mut empty_app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        empty_app.doc = nybble_core::Document::from_bytes(Vec::new(), false);
        let _ = empty_app.update(Message::AddBookmark);
        assert!(empty_app.bookmarks.is_empty());
        assert!(empty_app.status_message.contains("empty document"));

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file_a.clone(), file_b.clone()],
            config_dir: Some(cfg_dir.clone()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        app.cursor = 0x1F;
        app.selection = Some((0x10, 0x1F));
        let _ = app.update(Message::SetBookmarkColor(BookmarkColor::Green));
        let _ = app.update(Message::BookmarkInputChanged(String::new()));
        let _ = app.update(Message::AddBookmark);
        assert_eq!(app.bookmarks[0].offset, 0x10);
        assert_eq!(app.bookmarks[0].length, 16);
        assert_eq!(app.bookmarks[0].label, "0x10");

        // 2. Save As persists bookmarks under new path
        let saved_as = dir.path().join("saved_copy.bin");
        let save_gen = 99u64;
        app.op_gen = save_gen;
        std::fs::write(&saved_as, vec![0xAAu8; 2048]).unwrap();
        let _ = app.update(Message::SaveCompleted {
            generation: save_gen,
            path: saved_as.clone(),
            saved_epoch: app.doc.edit_epoch(),
            result: Ok(()),
        });
        assert_eq!(
            crate::config::load_file_bookmarks(&cfg_dir, &saved_as)
                .value
                .len(),
            1
        );

        // 3. Workspace saves & restores format + diff_path + non-clobbered top_row; dirty guard prompts; unreadable entry leaves current tabs intact
        let _ = app.update(Message::SwitchTab(1));
        let _ = app.update(Message::SetFormatOverride(Some(
            nybble_formats::FormatKind::Protobuf,
        )));
        let _ = app.update(Message::SwitchTab(0));
        app.init_diff_session(
            nybble_core::Document::open(&file_r, true).unwrap(),
            "Right".to_owned(),
            false,
        );
        app.top_row = 3;
        app.cursor = 52;
        let ws_path = dir.path().join("full.nybble-workspace.toml");
        let mut ws = app.build_workspace_file();
        assert_eq!(ws.tabs[1].format.as_deref(), Some("protobuf"));
        assert!(ws.tabs[0].diff_path.is_some());
        ws.save_to_path(&ws_path).unwrap();

        // Dirty guard blocks immediate RequestOpenWorkspace and prompts
        let _ = app.doc.write_byte(0, 0xCC, EditMode::Overwrite);
        let _ = app.update(Message::RequestOpenWorkspace);
        assert!(matches!(
            app.pending_confirm,
            Some(super::PendingAction::OpenWorkspaceDialog)
        ));
        let _ = app.update(Message::ConfirmCancel);
        assert!(app.pending_confirm.is_none());

        // Broken workspace pointing only to a directory fails gracefully without wiping active tabs
        let bad_ws_path = dir.path().join("bad.nybble-workspace.toml");
        crate::config::WorkspaceFile {
            version: 1,
            active_tab: 0,
            tabs: vec![crate::config::WorkspaceTab {
                path: dir.path().to_path_buf(),
                read_only: false,
                cursor: 0,
                top_row: 0,
                base_address: 0,
                format: None,
                schema_path: None,
                diff_path: None,
                bookmarks: Vec::new(),
            }],
        }
        .save_to_path(&bad_ws_path)
        .unwrap();
        let _ = app.load_workspace_now(&bad_ws_path);
        assert_eq!(app.tab_count(), 2);

        // Reload valid workspace (include extra missing entry -> still succeeds & restores format, diff_path, top_row)
        ws.tabs.push(crate::config::WorkspaceTab {
            path: dir.path().join("missing.bin"),
            read_only: false,
            cursor: 0,
            top_row: 0,
            base_address: 0,
            format: None,
            schema_path: None,
            diff_path: None,
            bookmarks: Vec::new(),
        });
        ws.save_to_path(&ws_path).unwrap();
        let (mut ws_app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir.clone()),
            workspace: Some(ws_path),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(ws_app.tab_count(), 2);
        assert_eq!(ws_app.top_row, 3);
        assert_eq!(ws_app.cursor, 52);
        assert!(ws_app.diff.is_some());
        let gen_on_tab0 = ws_app.diff.as_ref().unwrap().diff_gen;
        assert!(gen_on_tab0 >= 1);
        let _ = ws_app.update(Message::SwitchTab(1));
        assert_eq!(
            ws_app.explicit_format,
            Some(nybble_formats::FormatKind::Protobuf)
        );
        // Switching back to tab 0 when diff.result was None auto-restarts diff
        let _ = ws_app.update(Message::SwitchTab(0));
        assert!(ws_app.diff.as_ref().unwrap().diff_gen > gen_on_tab0);

        // 4. Stale diff merge rejection & delete-to-EOF clamping + SplitPane delete-to-empty & BPR alignment
        let mut stale_app = test_app();
        let right_diff = nybble_core::Document::from_bytes(demo_png_bytes()[..32].to_vec(), true);
        stale_app.init_diff_session(right_diff, "Short".to_owned(), false);
        let diff_res = nybble_core::diff_sources(
            &stale_app.doc.snapshot(),
            &stale_app.diff.as_ref().unwrap().right_doc.snapshot(),
            nybble_core::DiffOptions::default(),
            &std::sync::atomic::AtomicBool::new(false),
            |_| {},
        )
        .unwrap();
        let dg = stale_app.diff.as_ref().unwrap().diff_gen;
        let _ = stale_app.update(Message::DiffCompleted {
            generation: dg,
            result: Ok(diff_res),
        });
        // Mutate left doc without running DiffCompleted -> merge must reject as stale
        let _ = stale_app.doc.write_byte(0, 0x00, EditMode::Overwrite);
        let _ = stale_app.update(Message::DiffMergeHunkToLeft(0));
        assert!(stale_app.status_message.contains("stale"));
        let _ = stale_app.update(Message::CloseDiff);

        // SplitPane: selection & anchor clamp when doc shrinks to empty; SetBytesPerRow aligns split.top_row
        stale_app.doc = nybble_core::Document::from_bytes(vec![0xABu8; 1024], false);
        stale_app.refresh_grid();
        let _ = stale_app.update(Message::ToggleSplitView);
        assert!(stale_app.split.is_some());
        if let Some(split) = &mut stale_app.split {
            split.cursor = 256;
            split.selection = Some((240, 256));
            split.selection_anchor = Some(240);
        }
        let _ = stale_app.update(Message::SetBytesPerRow(8));
        assert_eq!(stale_app.split.as_ref().unwrap().top_row, 256 / 8);
        stale_app.doc.replace_all(&[]).unwrap();
        stale_app.refresh_grid();
        let sp = stale_app.split.as_ref().unwrap();
        assert_eq!(sp.cursor, 0);
        assert_eq!(sp.selection, None);
        assert_eq!(sp.selection_anchor, None);
    }

    #[test]
    fn p3_blake3_and_byte_histogram_sidebar_controls() {
        let mut app = test_app();
        // Select PNG magic bytes 0..=7
        for _ in 0..7 {
            let _ = app.update(key_press(Key::Named(Named::ArrowRight), Modifiers::SHIFT));
        }
        let (_, _, _, stats) = app.selection_stats.as_ref().expect("selection stats");
        assert_eq!(
            stats.blake3,
            nybble_core::blake3_bytes(&demo_png_bytes()[..8])
        );
        assert_eq!(stats.byte_counts.iter().sum::<u64>(), 8);
        assert_eq!(stats.byte_counts[0x89], 1);
        assert_eq!(stats.byte_counts[b'P' as usize], 1);

        // DigestKind::Blake3 copy sets status with BLAKE3 hex
        let expected_b3_hex = stats.blake3_hex();
        let _ = app.update(Message::CopyDigest(super::DigestKind::Blake3));
        assert!(app.status_message.contains("BLAKE3"));
        assert!(app.status_message.contains(&expected_b3_hex));

        // Toggle Log/Lin scale & Histogram hover
        assert!(app.histogram_log_scale);
        let _ = app.update(Message::ToggleHistogramScale);
        assert!(!app.histogram_log_scale);
        assert!(app.status_message.contains("Linear"));
        let _ = app.update(Message::HistogramHovered(Some(b'P')));
        assert_eq!(app.histogram_hover, Some(b'P'));

        // Clearing selection clears stats & histogram hover
        let _ = app.update(key_press(Key::Named(Named::Escape), Modifiers::NONE));
        assert!(app.selection.is_none());
        assert_eq!(app.histogram_hover, None);

        // Histogram hover also clears on tab switch and SelectionStatsComputed
        let _ = app.update(Message::HistogramHovered(Some(0x89)));
        assert_eq!(app.histogram_hover, Some(0x89));
        let _ = app.update(Message::SelectionStatsComputed {
            generation: app.stats_gen,
            revision: app.doc.edit_epoch(),
            start: 0,
            len: 4,
            stats: Err("cancelled".to_owned()),
        });
        assert_eq!(app.histogram_hover, None);

        let dir = tempdir().unwrap();
        let tab2_path = dir.path().join("tab2.bin");
        std::fs::write(&tab2_path, vec![0xAAu8; 32]).unwrap();
        let _ = app.update(Message::HistogramHovered(Some(0xAA)));
        let _ = app.open_path_in_new_tab(tab2_path, false);
        assert_eq!(app.histogram_hover, None);
        app.cursor = 0;
        app.selection = Some((0, 7));
        let _ = app.refresh_selection_stats();
        let _ = app.update(Message::HistogramHovered(Some(0xAA)));
        assert_eq!(app.histogram_hover, Some(0xAA));
        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.histogram_hover, None);
    }

    #[test]
    fn p3_gap_closure_polish_regressions() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("polish.bin");
        // UTF-16LE 'A' (0x41, 0x00) + RGB8 (#123456) + padding to 16 bytes
        let mut payload = vec![
            0x41, 0x00, 0x12, 0x34, 0x56, 0x00, 0x00, 0x00, 0xAA, 0xBB, 0xCC, 0xDD, 0x11, 0x22,
            0x33, 0x44,
        ];
        std::fs::write(&path, &payload).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path],
            config_dir: Some(dir.path().to_path_buf()),
            base_address: 0x4000,
            ..LaunchConfig::default()
        });

        // 1. UTF-16 scalar seed extracts 'A' cleanly (no leading quote from display string)
        let bytes = app.doc.read_vec(0, 16).unwrap();
        let vals = nybble_core::DataInspector::decode(&bytes, Endianness::Little);
        assert_eq!(vals.utf16_scalar, Some('A'));

        // 2. UnixTimeMs and Rgb8 commit through inspector edit messages
        app.cursor = 8;
        let _ = app.update(Message::BeginInspectorEdit(
            InspectorField::UnixTimeMs,
            String::new(),
        ));
        let _ = app.update(Message::InspectorInputChanged(
            "2023-11-14T22:13:20.456Z".to_owned(),
        ));
        let _ = app.update(Message::CommitInspectorEdit);
        let expected_ms = 1_700_000_000_456i64.to_le_bytes();
        assert_eq!(app.doc.read_vec(8, 8).unwrap(), expected_ms);

        app.cursor = 2;
        let _ = app.update(Message::BeginInspectorEdit(
            InspectorField::Rgb8,
            String::new(),
        ));
        let _ = app.update(Message::InspectorInputChanged("#789ABC".to_owned()));
        let _ = app.update(Message::CommitInspectorEdit);
        assert_eq!(app.doc.read_vec(2, 3).unwrap(), vec![0x78, 0x9A, 0xBC]);

        // 3. Symbolic @base goto expressions
        assert_eq!(super::resolve_goto_offset("@base", 0, 16, 0x4000), Ok(0));
        assert_eq!(
            super::resolve_goto_offset("@BASE + 0xA", 0, 16, 0x4000),
            Ok(10)
        );
        assert_eq!(
            super::resolve_goto_offset("@base+15", 0, 16, 0x4000),
            Ok(15)
        );
        assert_eq!(super::resolve_goto_offset("@base-0", 0, 16, 0x4000), Ok(0));
        assert!(super::resolve_goto_offset("@base-1", 0, 16, 0x4000).is_err());
        assert!(super::resolve_goto_offset("@base+16", 0, 16, 0x4000).is_err());
        assert!(super::resolve_goto_offset("@base+0xFFFFFFFFFFFFFFFF", 0, 16, u64::MAX).is_err());

        // 4. Whole-file stats & histogram without active selection, plus CRC64 copy
        app.selection = None;
        let _ = app.update(Message::ComputeFileStats);
        assert!(app.file_stats_requested);
        let (_, start, len, stats) = app.selection_stats.as_ref().expect("whole-file stats");
        assert_eq!((*start, *len), (0, 16));
        payload[2..5].copy_from_slice(&[0x78, 0x9A, 0xBC]);
        payload[8..16].copy_from_slice(&expected_ms);
        assert_eq!(stats.byte_counts.iter().sum::<u64>(), 16);
        let _ = app.update(Message::CopyDigest(super::DigestKind::Crc64));
        assert!(app.status_message.contains("Copied CRC64-XZ"));

        let _ = app.update(Message::ClearFileStats);
        assert!(!app.file_stats_requested);
        assert!(app.selection_stats.is_none());
    }

    #[test]
    fn copy_as_reports_data_past_4_gib_as_an_error_for_addressed_formats() {
        use nybble_core::CopyFormat;

        // Intel HEX and S-Record have 32-bit addresses. For data that extends past 4 GiB the
        // encoder returns an "ERROR: ..." line instead of records, which was put on the
        // clipboard while the status bar reported "Copied N byte(s)".
        let dir = tempdir().unwrap();
        let file = dir.path().join("data.bin");
        std::fs::write(&file, [0xA5u8; 32]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file],
            config_dir: Some(dir.path().join("cfg")),
            base_address: 0xFFFF_FFF0,
            ..LaunchConfig::default()
        });

        // 32 bytes from 0xFFFF_FFF0 run past 0xFFFF_FFFF: nothing is copied.
        app.selection = Some((0, 31));
        for (fmt, name) in [
            (CopyFormat::IntelHex, "Intel HEX"),
            (CopyFormat::SRecord, "S-Record"),
        ] {
            let task = app.update(Message::CopyAs(fmt));
            assert_eq!(task.units(), 0, "nothing goes to the clipboard");
            assert!(
                app.status_message.starts_with(&format!(
                    "Copy as {fmt:?} failed: {name} addresses are limited to 32 bits"
                )),
                "{}",
                app.status_message
            );
        }
        // The first 16 bytes end at 0xFFFF_FFFF and are copied as before.
        app.selection = Some((0, 15));
        let task = app.update(Message::CopyAs(CopyFormat::IntelHex));
        assert_eq!(task.units(), 1);
        assert_eq!(app.status_message, "Copied 16 byte(s) as IntelHex");

        // Copy from the right side of a diff uses file offsets; a sparse file reaches past 4 GiB
        // without using the disk space.
        #[cfg(unix)]
        {
            let big = dir.path().join("big.bin");
            std::fs::File::create(&big)
                .unwrap()
                .set_len(0x1_0000_0010)
                .unwrap();
            let _ = app.update(Message::DiffFilePicked(Some(big)));
            app.diff.as_mut().unwrap().right_selection = Some((0xFFFF_FFF8, 0x1_0000_0007));
            let task = app.update(Message::CopyDiffRight(CopyFormat::SRecord));
            assert_eq!(task.units(), 0);
            assert!(
                app.status_message.starts_with(
                    "Copy from Right diff as SRecord failed: S-Record addresses are limited to 32 bits"
                ),
                "{}",
                app.status_message
            );
            app.diff.as_mut().unwrap().right_selection = Some((0xFFFF_FFF8, 0xFFFF_FFFF));
            let task = app.update(Message::CopyDiffRight(CopyFormat::SRecord));
            assert_eq!(task.units(), 1);
            assert_eq!(
                app.status_message,
                "Copied 8 byte(s) from Right diff as SRecord"
            );
        }
    }

    #[test]
    fn tab_diff_and_hex_context_menu_actions() {
        let dir = tempdir().unwrap();
        let path_a = dir.path().join("tab_a.bin");
        let path_b = dir.path().join("tab_b.bin");
        std::fs::write(&path_a, b"AAAABBBBCCCCDDDD").unwrap();
        std::fs::write(&path_b, b"AAAABBBBCCCCDDDD").unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path_a, path_b],
            config_dir: Some(dir.path().to_path_buf()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.tab_count(), 2);

        // Edit Tab #2 in memory (unsaved), switch back to Tab #1, and compare Tab #1 against Tab #2
        assert_eq!(app.active_tab_index(), 0);
        let _ = app.update(Message::SwitchTab(1));
        assert_eq!(app.active_tab_index(), 1);
        app.doc.overwrite(4, b"ZZZZ").unwrap();
        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.active_tab_index(), 0);
        let _ = app.update(Message::DiffWithTab(1));
        {
            let diff = app.diff.as_ref().expect("tab-to-tab diff session");
            assert!(diff.right_label.contains("Tab #2"));
            assert!(diff.right_label.contains("*"));
            assert_eq!(diff.right_doc.read_vec(4, 4).unwrap(), b"ZZZZ");
        }
        // Diffing active tab with itself is a safe no-op with clear status
        let _ = app.update(Message::DiffWithTab(0));
        assert!(
            app.status_message
                .contains("Cannot compare a tab with itself")
        );

        // Right-clicking in diff right pane opens DiffRight context menu & copies/merges
        let (pw, ph) = app.grid_config.pixel_dimensions();
        let (lw, lh) = app.grid_config.logical_dimensions();
        let to_logical = |px: usize, py: usize| {
            iced::Point::new(
                (px as f32) * (lw / pw.max(1) as f32),
                (py as f32) * (lh / ph.max(1) as f32),
            )
        };
        let cfg = app.grid_config;
        let col4_pt = to_logical(
            cfg.pad_x + cfg.hex_byte_col(4) * cfg.cell_w + 1,
            cfg.pad_y + cfg.row_height + 2,
        );
        let _ = app.update(Message::DiffRightRightPressed {
            local: col4_pt,
            window: iced::Point::new(300.0, 200.0),
        });
        assert!(matches!(
            app.context_menu.map(|c| c.target),
            Some(super::ContextMenuTarget::DiffRight { offset: 4 })
        ));
        let _ = app.update(Message::CopyDiffRight(nybble_core::CopyFormat::SpacedHex));
        assert!(
            app.status_message
                .contains("Copied 1 byte(s) from Right diff")
        );

        let _ = app.update(Message::CloseDiff);

        // Right-clicking inside an existing selection preserves the selection; outside moves cursor
        app.cursor = 6;
        app.selection = Some((4, 7));
        let col5_pt = to_logical(
            cfg.pad_x + cfg.hex_byte_col(5) * cfg.cell_w + 1,
            cfg.pad_y + cfg.row_height + 2,
        );
        let _ = app.update(Message::GridRightPressed {
            local: col5_pt,
            window: iced::Point::new(150.0, 120.0),
        });
        assert_eq!(app.selection, Some((4, 7)));
        assert!(matches!(
            app.context_menu.map(|c| c.target),
            Some(super::ContextMenuTarget::Primary {
                offset: 5,
                pane: ActivePane::Hex
            })
        ));

        // Escape dismisses context menu first cleanly without clearing selection
        let _ = app.update(key_press(Key::Named(Named::Escape), Modifiers::empty()));
        assert!(app.context_menu.is_none());
        assert_eq!(app.selection, Some((4, 7)));

        // ZeroSelectionOrCursor zeros selected range with single-step Undo
        let _ = app.update(Message::ZeroSelectionOrCursor);
        assert_eq!(app.doc.read_vec(4, 4).unwrap(), vec![0, 0, 0, 0]);
        let _ = app.update(Message::Undo);
        assert_eq!(app.doc.read_vec(4, 4).unwrap(), b"BBBB");

        // Right-clicking outside selection clears selection & moves cursor
        let col1_pt = to_logical(
            cfg.pad_x + cfg.hex_byte_col(1) * cfg.cell_w + 1,
            cfg.pad_y + cfg.row_height + 2,
        );
        let _ = app.update(Message::GridRightPressed {
            local: col1_pt,
            window: iced::Point::new(90.0, 120.0),
        });
        assert_eq!(app.selection, None);
        assert_eq!(app.cursor, 1);
        let _ = app.update(Message::CopyOffset(0x101));
        assert!(app.status_message.contains("0x101"));

        // SelectAll, SearchSelectedBytes, and DeleteSelection
        let _ = app.update(Message::SelectAll);
        assert_eq!(app.selection, Some((0, 15)));
        app.selection = Some((0, 3));
        let _ = app.update(Message::SearchSelectedBytes);
        assert_eq!(app.active_bar, super::ActiveBar::Search);
        assert_eq!(app.search_input, "41 41 41 41");
        let _ = app.update(Message::DeleteSelection);
        assert_eq!(app.doc.len(), 12);
        assert_eq!(app.doc.read_vec(0, 4).unwrap(), b"BBBB");
        let _ = app.update(Message::Undo);
        assert_eq!(app.doc.len(), 16);

        // Regression check: Backspace in Insert mode with File Stats active must only delete 1 byte when selection is None
        let _ = app.update(Message::ToggleBar(super::ActiveBar::Search));
        let _ = app.update(Message::ComputeFileStats);
        app.edit_mode = EditMode::Insert;
        app.cursor = 4;
        app.selection = None;
        let _ = app.update(key_press(Key::Named(Named::Backspace), Modifiers::empty()));
        assert_eq!(app.doc.len(), 15);
    }

    #[test]
    fn new_file_tab_typing_and_save_flow() {
        let dir = tempdir().unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(dir.path().to_path_buf()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let initial_tabs = app.tab_count();

        // Trigger NewFile message and Cmd+N shortcut
        let _ = app.update(Message::NewFile);
        assert_eq!(app.tab_count(), initial_tabs + 1);
        assert!(app.doc.is_empty());
        assert!(!app.doc.read_only());
        assert_eq!(app.edit_mode, EditMode::Insert);
        assert!(app.title().contains("Untitled 1"));

        // Type hex nibbles '4', '1' -> 0x41 ('A'), then switch to ASCII and type 'B'
        let key_char = |s: &str| {
            Message::KeyboardEvent(keyboard::Event::KeyPressed {
                key: Key::Character(s.into()),
                modified_key: Key::Character(s.into()),
                physical_key: keyboard::key::Physical::Code(keyboard::key::Code::KeyA),
                location: Location::Standard,
                modifiers: Modifiers::empty(),
                text: Some(s.into()),
                repeat: false,
            })
        };
        let _ = app.update(key_char("4"));
        let _ = app.update(key_char("1"));
        assert_eq!(app.doc.read_vec(0, 1).unwrap(), vec![0x41]);
        app.active_pane = ActivePane::Ascii;
        let _ = app.update(key_char("B"));
        assert_eq!(app.doc.read_vec(0, 2).unwrap(), b"AB");

        // Cmd+N creates a second empty untitled file with incrementing label
        let _ = app.update(key_press(Key::Character("n".into()), Modifiers::CTRL));
        assert_eq!(app.tab_count(), initial_tabs + 2);
        assert!(app.title().contains("Untitled 2"));
        assert!(app.doc.is_empty());

        // Compare Untitled 2 against Untitled 1 directly
        let tab1_idx = app.active_tab_index() - 1;
        let _ = app.update(Message::DiffWithTab(tab1_idx));
        let diff = app.diff.as_ref().expect("diff between new files");
        assert!(diff.right_label.contains("Untitled 1"));
        assert_eq!(diff.right_doc.read_vec(0, 2).unwrap(), b"AB");

        // Completing Save updates title from Untitled 2 to saved filename
        let out_path = dir.path().join("created.bin");
        std::fs::write(&out_path, b"").unwrap();
        let save_gen = app.op_gen + 1;
        app.op_gen = save_gen;
        let _ = app.update(Message::SaveCompleted {
            generation: save_gen,
            path: out_path,
            saved_epoch: app.doc.edit_epoch(),
            result: Ok(()),
        });
        assert!(app.title().contains("created.bin"));
        assert!(!app.title().contains("Untitled 2"));
    }

    #[test]
    fn open_selection_and_parsed_node_as_virtual_tab() {
        let dir = tempdir().unwrap();
        let blob_path = dir.path().join("firmware.bin");
        let embedded_png = demo_png_bytes();
        let mut blob = vec![0xFFu8; 32];
        let png_off = blob.len() as u64;
        blob.extend_from_slice(&embedded_png);
        blob.extend_from_slice(&[0xAAu8; 16]);
        std::fs::write(&blob_path, &blob).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![blob_path],
            config_dir: Some(dir.path().to_path_buf()),
            bytes_per_row: Some(16),
            base_address: 0x0800_0000,
            ..LaunchConfig::default()
        });
        assert_eq!(app.tab_count(), 1);

        // Selecting embedded PNG range and triggering OpenSelectionInTab opens a zero-copy virtual tab
        let png_end = png_off + embedded_png.len() as u64 - 1;
        app.selection = Some((png_off, png_end));
        let _ = app.update(Message::OpenSelectionInTab);
        assert_eq!(app.tab_count(), 2);
        assert_eq!(app.doc.len(), embedded_png.len() as u64);
        assert_eq!(
            app.doc.read_vec(0, embedded_png.len()).unwrap(),
            embedded_png
        );
        assert_eq!(app.base_address, 0);
        assert!(app.title().contains("firmware.bin"));
        assert!(app.title().contains("0x20"));

        // Re-running auto-sniff on the virtual slice recognizes it as a valid PNG container
        let slice_parsed = parse_document_for_state(&app.doc, None, None, &app.schema_registry);
        assert_eq!(slice_parsed.format, nybble_formats::FormatKind::Png);

        // Open a specific chunk (IHDR) from the slice as a recursive virtual tab
        let ihdr = slice_parsed
            .roots
            .iter()
            .chain(slice_parsed.roots.iter().flat_map(|r| r.children.iter()))
            .find(|c| c.name.contains("IHDR"))
            .expect("IHDR chunk in parsed PNG slice");
        let _ = app.update(Message::OpenSliceInTab {
            offset: ihdr.offset,
            length: ihdr.length,
            label: Some(ihdr.name.clone()),
        });
        assert_eq!(app.tab_count(), 3);
        assert!(app.title().contains("::"));
        assert!(app.title().contains("IHDR"));
        assert_eq!(app.doc.len(), ihdr.length);

        // Editing the virtual slice is isolated from its parent slice and parent blob
        let orig_head = app.doc.read_vec(0, 4).unwrap();
        app.doc.overwrite(0, b"XXXX").unwrap();
        let _ = app.update(Message::DiffWithTab(1));
        let diff = app.diff.as_ref().expect("diff between slice and parent");
        assert!(diff.right_label.contains("0x20"));
        assert_eq!(diff.right_doc.read_vec(ihdr.offset, 4).unwrap(), orig_head);
        assert_eq!(app.doc.read_vec(0, 4).unwrap(), b"XXXX");
        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.doc.read_vec(png_off, 4).unwrap(), b"\x89PNG");
    }

    #[test]
    fn command_palette_anomalies_fuzzy_jump_and_keyboard_navigation() {
        let dir = tempdir().unwrap();
        let png_path = dir.path().join("sample.png");
        let png_bytes = demo_png_bytes();
        // Corrupt the last byte of IHDR (its CRC32) if a checksum-verified TOML schema or dirty edit is tested
        std::fs::write(&png_path, &png_bytes).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![png_path],
            config_dir: Some(dir.path().to_path_buf()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert!(!app.command_palette_open);

        // Load a checksum-verified TOML schema over sample bytes with a corrupted checksum node
        let schema_path = dir.path().join("chk.toml");
        std::fs::write(
            &schema_path,
            r#"
name = "Checksum Box"
id = "chkbox"
endian = "big"

[[magics]]
offset = 0
hex = "89 50 4E 47"

[[fields]]
name = "Magic"
kind = "u32"

[[fields]]
name = "BoxCrc"
kind = "u32"
verify = { algo = "crc32", start = 0, len = 4 }
"#,
        )
        .unwrap();
        let _ = app.update(Message::SchemaDialogPicked(Some(schema_path)));
        app.parsed = parse_document_for_state(
            &app.doc,
            None,
            app.explicit_schema.as_deref(),
            &app.schema_registry,
        );
        // Make doc dirty so Unsaved Edits anomaly also surfaces
        app.doc.overwrite(4, b"AB").unwrap();

        // Cmd+K opens palette and pins Anomaly entries at top when empty or filtered by '!'
        let _ = app.update(key_press(Key::Character("k".into()), Modifiers::CTRL));
        assert!(app.command_palette_open);
        let (all_items, anom_cnt) = app.build_palette_items();
        assert!(
            anom_cnt >= 2,
            "expected checksum + dirty anomalies, got {anom_cnt}"
        );
        let top_empty = crate::palette::filter_and_rank(all_items.clone(), "", 10);
        assert_eq!(
            top_empty[0].category,
            crate::palette::PaletteCategory::Anomaly
        );
        let only_anom = crate::palette::filter_and_rank(all_items, "!", 10);
        assert_eq!(only_anom.len(), anom_cnt);

        // Arrow navigation wraps/moves cleanly and Escape closes without clearing selection
        app.selection = Some((2, 5));
        let _ = app.update(key_press(Key::Named(Named::ArrowDown), Modifiers::empty()));
        assert_eq!(app.command_palette_selected, 1);
        let _ = app.update(key_press(Key::Named(Named::ArrowUp), Modifiers::empty()));
        assert_eq!(app.command_palette_selected, 0);
        let _ = app.update(key_press(Key::Named(Named::Escape), Modifiers::empty()));
        assert!(!app.command_palette_open);
        assert_eq!(app.selection, Some((2, 5)));

        // Reopen on PNG auto-parse, filter '@IHDR' -> ExecuteSelected jumps cursor to IHDR offset
        let _ = app.update(Message::Undo);
        let _ = app.update(Message::ClearExplicitSchema);
        app.parsed = parse_document_for_state(&app.doc, None, None, &app.schema_registry);
        let _ = app.update(Message::ToggleCommandPalette);
        let _ = app.update(Message::CommandPaletteQueryChanged("@IHDR".to_owned()));
        let _ = app.update(Message::CommandPaletteExecuteSelected);
        assert!(!app.command_palette_open);
        assert_eq!(app.cursor, 8);

        // '>endian' toggles endianness via CommandPaletteExecuteSelected
        let prev_endian = app.endianness;
        let _ = app.update(Message::ToggleCommandPalette);
        let _ = app.update(Message::CommandPaletteQueryChanged(">endian".to_owned()));
        let _ = app.update(Message::CommandPaletteExecuteSelected);
        assert_ne!(app.endianness, prev_endian);
    }

    #[test]
    fn pre_save_integrity_checklist_detects_repairs_and_saves_cleanly() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("sample.png");
        let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        let push_chunk = |out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]| {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(tag);
            out.extend_from_slice(data);
            let mut crc_in = Vec::with_capacity(4 + data.len());
            crc_in.extend_from_slice(tag);
            crc_in.extend_from_slice(data);
            out.extend_from_slice(&nybble_core::crc32_bytes(&crc_in).to_be_bytes());
        };
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&16u32.to_be_bytes());
        ihdr.extend_from_slice(&16u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
        push_chunk(&mut png, b"IHDR", &ihdr);
        push_chunk(&mut png, b"IEND", &[]);
        std::fs::write(&path, &png).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path],
            config_dir: Some(dir.path().to_path_buf()),
            ..LaunchConfig::default()
        });

        // Modify IHDR height byte without fixing CRC32
        app.doc.overwrite(23, &[32]).unwrap();
        let broken_crc = app.doc.read_vec(29, 4).unwrap();
        let _ = app.update(Message::Save);

        // Save must pause and open Pre-Save Integrity Repair Checklist
        let state = app.integrity_checklist.as_ref().expect("checklist opened");
        assert_eq!(state.issues.len(), 1);
        assert_eq!(state.issues[0].offset, 29);
        assert_eq!(state.selected, vec![true]);

        // Jumping highlights the stale CRC bytes while keeping checklist open
        let _ = app.update(Message::IntegrityJumpToIssue(0));
        assert!(app.integrity_checklist.is_some());
        assert_eq!(app.cursor, 29);
        assert_eq!(app.selection, Some((29, 32)));

        // Repair & Save applies expected CRC in 1 undoable step and closes checklist
        let _ = app.update(Message::IntegrityRepairAndContinue);
        assert!(app.integrity_checklist.is_none());
        assert!(app.scan_active_integrity().issues.is_empty());
        assert_ne!(app.doc.read_vec(29, 4).unwrap(), broken_crc);

        // Single undo reverts repaired CRC bytes back to stale value
        let _ = app.update(Message::Undo);
        assert_eq!(app.doc.read_vec(29, 4).unwrap(), broken_crc);
    }

    #[test]
    fn integrity_check_covers_every_png_chunk_and_only_passes_files_it_checked() {
        let mut png = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        for i in 0..=600u32 {
            let tag = if i < 600 { b"tEXt" } else { b"IEND" };
            png.extend_from_slice(&0u32.to_be_bytes());
            png.extend_from_slice(tag);
            png.extend_from_slice(&nybble_core::crc32_bytes(tag).to_be_bytes());
        }
        let dir = tempdir().unwrap();
        let path = dir.path().join("chunks.png");
        std::fs::write(&path, &png).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path],
            config_dir: Some(dir.path().to_path_buf()),
            ..LaunchConfig::default()
        });
        let check = |app: &mut NybbleApp| {
            let _ = app.update(Message::RunIntegrityCheck);
            app.status_message.clone()
        };
        assert!(check(&mut app).starts_with("Integrity check passed"));

        // A stale CRC in a chunk past the 512th is found, before a save too.
        let bad_crc = 8 + 590 * 12 + 8;
        app.doc.overwrite(bad_crc, &[0; 4]).unwrap();
        assert_eq!(check(&mut app), "Found 1 integrity issue(s)");
        let _ = app.update(Message::Save);
        assert_eq!(
            app.status_message,
            "Pre-save check found 1 integrity issue(s)"
        );
        assert_eq!(
            app.integrity_checklist.as_ref().unwrap().issues[0].offset,
            bad_crc
        );

        // Cut off in its last chunk, the file is only checked up to there.
        let len = app.doc.len();
        app.doc.delete(len - 1, 1).unwrap();
        let not_checked =
            " | Not checked: PNG chunks from #600 at 0x1C28 (cut off by the end of the file)";
        assert_eq!(
            check(&mut app),
            format!("Found 1 integrity issue(s){not_checked}")
        );
        let _ = app.update(Message::IntegrityRepairAndContinue);
        assert_eq!(
            check(&mut app),
            format!("Integrity check incomplete — no issues found so far{not_checked}")
        );

        // Without its signature, it is a file that Nybble has nothing to check in.
        app.doc.overwrite(0, &[0; 8]).unwrap();
        assert!(check(&mut app).starts_with("Nothing to check"));
        assert!(app.integrity_checklist.is_none());
    }

    #[test]
    fn saves_are_checked_first_and_say_what_was_not_checked() {
        use std::path::Path;
        use std::sync::atomic::AtomicBool;

        /// Does what the thread of a save in progress does.
        fn finish_save(app: &mut NybbleApp, path: &Path) {
            assert_eq!(app.status_message, format!("Saving {}...", path.display()));
            let (generation, saved_epoch) = (app.save_in_flight.unwrap(), app.doc.edit_epoch());
            (app.doc.snapshot())
                .write_atomic_to_path(path, &AtomicBool::new(false), |_| {})
                .unwrap();
            let _ = app.update(Message::SaveCompleted {
                generation,
                path: path.to_path_buf(),
                saved_epoch,
                result: Ok(()),
            });
        }

        const NOT_CHECKED: &str =
            " | Not checked: PNG chunks from #1 at 0x14 (cut off by the end of the file)";
        let dir = tempdir().unwrap();
        let path = dir.path().join("cut-off.png");
        let copy = dir.path().join("copy.png");
        let boot = || {
            // A stale CRC in a file that ends before its last chunk.
            std::fs::write(&path, b"\x89PNG\r\n\x1a\n\0\0\0\0tEXt\0\0\0\0").unwrap();
            let (mut app, _) = NybbleApp::boot(LaunchConfig {
                files: vec![path.clone()],
                ..LaunchConfig::default()
            });
            app.doc.overwrite(0, &[0x89]).unwrap();
            app
        };

        for (save, target) in [
            (Message::Save, &path),
            (Message::SaveAsDialogPicked(Some(copy.clone())), &copy),
        ] {
            for (go_on, issues_left) in [
                (Message::IntegrityRepairAndContinue, 0),
                (Message::IntegritySaveAnyway, 1),
            ] {
                let mut app = boot();
                let _ = app.update(save.clone());
                assert_eq!(app.integrity_checklist.as_ref().unwrap().issues.len(), 1);
                assert_eq!(
                    app.status_message,
                    format!("Pre-save check found 1 integrity issue(s){NOT_CHECKED}")
                );
                let _ = app.update(go_on);
                finish_save(&mut app, target);
                assert_eq!(
                    app.status_message,
                    format!("Saved {}{NOT_CHECKED}", target.display())
                );
                assert_eq!(app.scan_active_integrity().issues.len(), issues_left);
            }

            // With the check off, nothing is left of an earlier one.
            let mut app = boot();
            let _ = app.update(save.clone());
            let _ = app.update(Message::IntegrityDismiss);
            app.config.pre_save_integrity_check = false;
            let _ = app.update(save);
            assert!(app.integrity_checklist.is_none());
            finish_save(&mut app, target);
            assert_eq!(app.status_message, format!("Saved {}", target.display()));
        }

        // A file without edits is copied as it is.
        let mut app = boot();
        let _ = app.update(Message::Undo);
        let _ = app.update(Message::SaveAsDialogPicked(Some(copy.clone())));
        assert!(app.integrity_checklist.is_none());
        finish_save(&mut app, &copy);
        assert_eq!(app.status_message, format!("Saved {}", copy.display()));

        // A file with another hard link is patched in place, at once.
        #[cfg(unix)]
        {
            let mut app = boot();
            std::fs::hard_link(&path, dir.path().join("link.png")).unwrap();
            let _ = app.update(Message::Save);
            let _ = app.update(Message::IntegrityRepairAndContinue);
            assert_eq!(
                app.status_message,
                format!("Saved (InPlaceOverwrite){NOT_CHECKED}")
            );
        }
    }

    #[test]
    fn manual_integrity_check_reports_clean_or_opens_checklist() {
        let dir = tempdir().unwrap();
        let wav_path = dir.path().join("bad.wav");
        let mut wav = vec![0u8; 44];
        wav[0..4].copy_from_slice(b"RIFF");
        wav[4..8].copy_from_slice(&36u32.to_le_bytes()); // valid
        wav[8..12].copy_from_slice(b"WAVE");
        std::fs::write(&wav_path, &wav).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![wav_path],
            config_dir: Some(dir.path().to_path_buf()),
            ..LaunchConfig::default()
        });

        let _ = app.update(Message::RunIntegrityCheck);
        assert!(app.integrity_checklist.is_none());
        assert!(app.status_message.contains("passed"));

        // Corrupt RIFF size field and re-check manually
        app.doc.overwrite(4, &1234u32.to_le_bytes()).unwrap();
        let _ = app.update(Message::RunIntegrityCheck);
        assert_eq!(app.integrity_checklist.as_ref().unwrap().issues.len(), 1);

        // Unselect item + Enter does nothing; Escape dismisses cleanly
        let _ = app.update(Message::IntegrityToggleItem(0));
        assert_eq!(
            app.integrity_checklist.as_ref().unwrap().selected,
            vec![false]
        );
        let _ = app.update(key_press(Key::Named(Named::Escape), Modifiers::empty()));
        assert!(app.integrity_checklist.is_none());

        // Pending after_save_action is cleared when user cancels pre-save checklist
        app.after_save_action = Some(crate::app::PendingAction::CloseTab(0));
        let _ = app.update(Message::Save);
        assert!(app.integrity_checklist.is_some());
        let _ = app.update(Message::IntegrityDismiss);
        assert!(app.integrity_checklist.is_none());
        assert!(app.after_save_action.is_none());

        // Save Anyway clears checklist without repairing bytes
        let _ = app.update(Message::Save);
        assert!(app.integrity_checklist.is_some());
        let _ = app.update(Message::IntegritySaveAnyway);
        assert!(app.integrity_checklist.is_none());
        assert_eq!(app.doc.read_vec(4, 4).unwrap(), 1234u32.to_le_bytes());
    }

    #[test]
    fn watch_mode_auto_reloads_clean_file_computes_build_delta_and_diffs_prev() {
        let dir = tempdir().unwrap();
        let path = dir.path().join("build.png");
        let mut png1 = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        let push_chunk = |out: &mut Vec<u8>, tag: &[u8; 4], data: &[u8]| {
            out.extend_from_slice(&(data.len() as u32).to_be_bytes());
            out.extend_from_slice(tag);
            out.extend_from_slice(data);
            let mut crc_in = Vec::with_capacity(4 + data.len());
            crc_in.extend_from_slice(tag);
            crc_in.extend_from_slice(data);
            out.extend_from_slice(&nybble_core::crc32_bytes(&crc_in).to_be_bytes());
        };
        push_chunk(
            &mut png1,
            b"IHDR",
            &[0, 0, 0, 16, 0, 0, 0, 16, 8, 6, 0, 0, 0],
        );
        push_chunk(&mut png1, b"IDAT", &[1, 2, 3, 4]);
        push_chunk(&mut png1, b"IEND", &[]);
        std::fs::write(&path, &png1).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            config_dir: Some(dir.path().to_path_buf()),
            ..LaunchConfig::default()
        });
        assert!(!app.watch_mode);

        // Enable Watch Mode via message
        let _ = app.update(Message::ToggleWatchMode);
        assert!(app.watch_mode);
        assert!(app.title().contains("[WATCH]"));
        assert_eq!(app.watch_reload_count, 0);

        // Rebuild on disk with larger IDAT payload
        let mut png2 = vec![0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
        push_chunk(
            &mut png2,
            b"IHDR",
            &[0, 0, 0, 16, 0, 0, 0, 16, 8, 6, 0, 0, 0],
        );
        push_chunk(&mut png2, b"IDAT", &[1, 2, 3, 4, 5, 6, 7, 8]);
        push_chunk(&mut png2, b"IEND", &[]);
        let tmp = dir.path().join("build.png.tmp");
        std::fs::write(&tmp, &png2).unwrap();
        std::fs::rename(&tmp, &path).unwrap();

        let _ = app.update(Message::WatchTick);
        assert_eq!(app.watch_reload_count, 1);
        assert_eq!(app.doc.len(), png2.len() as u64);
        assert!(!app.external_change_detected);
        let delta = app.watch_delta.as_ref().expect("delta summary recorded");
        assert_eq!(delta.old_len, png1.len() as u64);
        assert_eq!(delta.new_len, png2.len() as u64);
        assert!(delta.changed_bytes.unwrap() > 0);
        assert!(delta.first_change_offset.is_some());
        assert!(
            delta.top_regions.iter().any(|(name, _)| name == "IDAT"),
            "expected IDAT region attribution, got {:?}",
            delta.top_regions
        );

        // Jump to first build change moves cursor
        let expected_off = delta.first_change_offset.unwrap();
        let _ = app.update(Message::WatchJumpFirstChange);
        assert_eq!(app.cursor, expected_off);

        // Diff vs Previous opens side-by-side binary diff against build #0
        let _ = app.update(Message::WatchDiffPrevious);
        let diff = app.diff.as_ref().expect("diff session opened");
        assert_eq!(diff.right_label, "Previous Build (Watch)");
        assert_eq!(diff.right_doc.len(), png1.len() as u64);
    }

    #[test]
    fn watch_mode_pauses_when_buffer_dirty_and_refuses_untitled_tabs() {
        let mut untitled_app = test_app();
        let _ = untitled_app.update(Message::NewFile);
        assert!(untitled_app.doc.path().is_none());
        let _ = untitled_app.update(Message::ToggleWatchMode);
        assert!(!untitled_app.watch_mode);

        let dir = tempdir().unwrap();
        let path = dir.path().join("dirty_watch.bin");
        std::fs::write(&path, b"BUILD_A").unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![path.clone()],
            watch: true,
            config_dir: Some(dir.path().to_path_buf()),
            ..LaunchConfig::default()
        });
        assert!(app.watch_mode);

        // Dirty the in-memory buffer, then replace backing file on disk
        app.doc.overwrite(0, b"X").unwrap();
        std::fs::write(&path, b"BUILD_B_LONGER").unwrap();

        let _ = app.update(Message::WatchTick);
        // Must pause & preserve unsaved edits rather than clobbering them
        assert_eq!(app.watch_reload_count, 0);
        assert!(app.watch_delta.is_none());
        assert!(app.external_change_detected);
        assert_eq!(app.doc.read_vec(0, 7).unwrap(), b"XUILD_A");
    }

    #[test]
    fn exports_layout_and_schema_to_c_rust_and_csv_files() {
        use nybble_formats::LayoutExportFormat;
        let mut app = test_app();
        let dir = tempdir().unwrap();

        // 1. Copy & file-export built-in PNG layout
        let _ = app.update(Message::CopyLayoutExport(LayoutExportFormat::CStruct));
        assert!(app.status_message.contains("Copied C Struct"));

        let rs_out = dir.path().join("demo.rs");
        let _ = app.update(Message::ExportLayoutPicked(
            LayoutExportFormat::RustStruct,
            Some(rs_out.clone()),
        ));
        let rs_text = std::fs::read_to_string(&rs_out).unwrap();
        assert!(rs_text.contains("#[repr(C, packed)]"));
        assert!(rs_text.contains("pub ihdr_chunk_data_width: u32,"));

        let csv_out = dir.path().join("demo.csv");
        let _ = app.update(Message::ExportLayoutPicked(
            LayoutExportFormat::Csv,
            Some(csv_out.clone()),
        ));
        let csv_text = std::fs::read_to_string(&csv_out).unwrap();
        assert!(csv_text.contains("IHDR/Chunk Data/Width"));

        // 2. Load custom TOML schema and export C header directly from schema
        let schema_path = dir.path().join("hdr.toml");
        std::fs::write(
            &schema_path,
            "name = \"DemoHeader\"\nid = \"demo-hdr\"\nendian = \"big\"\n[[fields]]\nname = \"Magic\"\nkind = \"u64\"\n",
        )
        .unwrap();
        let _ = app.update(Message::SchemaDialogPicked(Some(schema_path)));
        let h_out = dir.path().join("hdr.h");
        let _ = app.update(Message::ExportLayoutPicked(
            LayoutExportFormat::CStruct,
            Some(h_out.clone()),
        ));
        let h_text = std::fs::read_to_string(&h_out).unwrap();
        assert!(h_text.contains("typedef struct {"));
        assert!(h_text.contains("uint64_t magic;"));
    }

    #[cfg(unix)]
    #[test]
    fn layout_export_replaces_an_existing_file_in_one_step() {
        use nybble_formats::LayoutExportFormat;
        use std::io::Read;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let mut app = test_app();
        let dir = tempdir().unwrap();
        let out = dir.path().join("layout.rs");
        std::fs::write(&out, b"// previous export\n").unwrap();
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o640)).unwrap();
        let mut previous = std::fs::File::open(&out).unwrap();
        let previous_ino = previous.metadata().unwrap().ino();

        let _ = app.update(Message::ExportLayoutPicked(
            LayoutExportFormat::RustStruct,
            Some(out.clone()),
        ));
        assert!(
            app.status_message.starts_with("Exported "),
            "{}",
            app.status_message
        );
        assert!(
            std::fs::read_to_string(&out)
                .unwrap()
                .contains("#[repr(C, packed)]")
        );
        // The export is written to a new file that then replaces the old one, so the old file
        // is never truncated or left partly written.
        let mut old_text = String::new();
        previous.read_to_string(&mut old_text).unwrap();
        assert_eq!(old_text, "// previous export\n");
        let meta = std::fs::metadata(&out).unwrap();
        assert_ne!(meta.ino(), previous_ino);
        assert_eq!(meta.permissions().mode() & 0o7777, 0o640);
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
    fn gui_outputs_follow_the_umask_and_keep_replaced_modes_but_the_session_stays_private() {
        use std::os::unix::fs::PermissionsExt;
        if !rerun_with_umask_027(
            "app::tests::gui_outputs_follow_the_umask_and_keep_replaced_modes_but_the_session_stays_private",
        ) {
            return;
        }
        let mode =
            |p: &std::path::Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        // New files get mode 0o666 limited by the umask, like those other tools create.
        let new_file_mode = 0o666 & !0o027;
        let dir = tempdir().unwrap();

        // Patch export: a new file, then a replaced one.
        let patch_out = dir.path().join("fix.ips");
        super::write_bytes_atomic(&patch_out, b"PATCH").unwrap();
        assert_eq!(mode(&patch_out), new_file_mode);
        std::fs::set_permissions(&patch_out, std::fs::Permissions::from_mode(0o640)).unwrap();
        super::write_bytes_atomic(&patch_out, b"PATCH2").unwrap();
        assert_eq!(mode(&patch_out), 0o640);
        assert_eq!(std::fs::read(&patch_out).unwrap(), b"PATCH2");

        let doc = nybble_core::Document::from_bytes(b"0123456789abcdef".to_vec(), true);
        let dump_out = dir.path().join("dump.txt");
        super::run_hex_dump_export_sync(
            &doc.snapshot(),
            0,
            16,
            nybble_core::HexDumpOptions::default(),
            &dump_out,
            &std::sync::atomic::AtomicBool::new(false),
            |_, _| {},
        )
        .unwrap();
        assert_eq!(mode(&dump_out), new_file_mode);

        // A workspace the user saves is an ordinary file; the session file kept in the
        // configuration directory stays private.
        let cfg_dir = dir.path().join("cfg");
        let data = dir.path().join("data.bin");
        std::fs::write(&data, [1u8, 2, 3, 4]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![data],
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        let workspace = dir.path().join("mine.nybble-workspace.toml");
        let _ = app.update(Message::SaveWorkspacePicked(Some(workspace.clone())));
        assert_eq!(mode(&workspace), new_file_mode);
        let _ = app.update(Message::SetRestoreLastSession(true));
        assert_eq!(mode(&super::last_session_path(&cfg_dir)), 0o600);
    }

    #[test]
    fn schema_manager_install_create_dropdown_select_and_remove_work() {
        use super::parse_document_for_path;

        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let sample_path = dir.path().join("custom.myfmt");
        std::fs::write(&sample_path, b"MYFM_PAYLOAD_DATA").unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![sample_path.clone()],
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });

        // 1. Open Schema Manager & create starter schema from current file
        let _ = app.update(Message::OpenSchemaManager);
        assert!(app.schema_manager_open);
        assert!(!app.schema_create_name.is_empty());
        let _ = app.update(Message::SchemaCreateNameChanged("MyFmt".to_owned()));
        let _ = app.update(Message::CreateStarterSchemaFromFile);
        assert_eq!(app.installed_schemas.len(), 1);
        assert_eq!(app.installed_schemas[0].id, "myfmt");
        assert!(user_schemas_dir(&cfg_dir).join("myfmt.toml").is_file());

        // Generated starter schema auto-detects sample_path cleanly
        let parsed = parse_document_for_path(
            &app.doc,
            app.doc.path(),
            app.explicit_format,
            app.explicit_schema.as_deref(),
            &app.schema_registry,
        );
        assert_eq!(parsed.format_label, "MyFmt");

        // 2. Install an external .toml schema with override_builtin = true
        let ext_toml = dir.path().join("png_ov.toml");
        std::fs::write(
            &ext_toml,
            r#"
name = "PngOverride"
id = "png-ov"
override_builtin = true
[[magics]]
offset = 0
hex = "89 50 4E 47"
[[fields]]
name = "Sig"
kind = "u32"
"#,
        )
        .unwrap();
        let _ = app.update(Message::InstallSchemaPicked(Some(ext_toml)));
        assert_eq!(app.installed_schemas.len(), 2);

        // Select installed schema from Structure Tree parser dropdown
        let _ = app.update(Message::SelectParser(super::ParserChoice::Schema {
            id: "png-ov".to_owned(),
            name: "PngOverride".to_owned(),
            builtin: false,
        }));
        assert_eq!(
            app.explicit_schema.as_ref().map(|s| s.id.as_str()),
            Some("png-ov")
        );
        assert!(!app.schema_manager_open);

        // 3. Remove installed schema safely deletes it from user schemas dir & catalog
        let installed_path = app
            .installed_schemas
            .iter()
            .find(|e| e.id == "png-ov")
            .unwrap()
            .path
            .clone();
        let _ = app.update(Message::RemoveInstalledSchema(installed_path.clone()));
        assert!(!installed_path.exists());
        assert!(app.explicit_schema.is_none());
        assert_eq!(app.installed_schemas.len(), 1);
    }

    /// Creates a FIFO (named pipe) at `path`.
    #[cfg(unix)]
    fn make_fifo(path: &std::path::Path) {
        let status = std::process::Command::new("mkfifo")
            .arg(path)
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo {} failed", path.display());
    }

    #[cfg(unix)]
    #[test]
    fn install_schema_copies_the_text_it_validated() {
        use std::io::Write as _;
        use std::os::unix::fs::symlink;

        // Installing read the schema once to validate it and again, with no size limit, to copy
        // it, so the installed file need not be what was validated. Here `src.toml` is pointed at
        // another file once its first read has begun, as when a file is replaced in between.
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let validated =
            "name = \"Swapped\"\nid = \"swapped\"\n[[fields]]\nname = \"A\"\nkind = \"u8\"\n";
        let fifo = dir.path().join("first.fifo");
        make_fifo(&fifo);
        let other = dir.path().join("other.toml");
        std::fs::write(&other, "not = = toml\n").unwrap();
        let src = dir.path().join("src.toml");
        symlink(&fifo, &src).unwrap();
        let writer = {
            let (fifo, src) = (fifo.clone(), src.clone());
            let relink = dir.path().join("relink.toml");
            std::thread::spawn(move || {
                // Opening the FIFO returns once the install has opened `src` to read it.
                let mut pipe = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
                symlink(&other, &relink).unwrap();
                std::fs::rename(&relink, &src).unwrap();
                pipe.write_all(validated.as_bytes()).unwrap();
            })
        };

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        let _ = app.update(Message::InstallSchemaPicked(Some(src)));
        let installed = std::fs::read_to_string(user_schemas_dir(&cfg_dir).join("swapped.toml"))
            .unwrap_or_else(|err| panic!("{err}: {}", app.status_message));
        assert_eq!(installed, validated, "{}", app.status_message);
        assert!(
            app.status_message.starts_with("Installed schema 'Swapped'"),
            "{}",
            app.status_message
        );
        assert_eq!(app.installed_schemas.len(), 1);
        assert_eq!(app.installed_schemas[0].id, "swapped");
        // Joined last: had the install not opened `src`, the writer would wait for it forever.
        writer.join().unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn install_reports_a_schema_that_loaded_whatever_other_files_fail() {
        // ':' may appear in a Unix file name, so another file's load error can start with the
        // installed file's path and ": ", like an error about the installed file itself.
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let user_dir = user_schemas_dir(&cfg_dir);
        std::fs::create_dir_all(&user_dir).unwrap();
        std::fs::write(user_dir.join("c.toml: x.toml"), "not = = toml\n").unwrap();
        let src = dir.path().join("src.toml");
        let schema = "name = \"C\"\nid = \"c\"\n[[fields]]\nname = \"A\"\nkind = \"u8\"\n";
        std::fs::write(&src, schema).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        let _ = app.update(Message::InstallSchemaPicked(Some(src)));
        let ids: Vec<&str> = app
            .installed_schemas
            .iter()
            .map(|e| e.id.as_str())
            .collect();
        assert_eq!(ids, ["c"], "{}", app.status_message);
        assert!(
            app.status_message.starts_with("Installed schema 'C'")
                && !app.status_message.contains("did not load")
                && app.status_message.contains("error(s)"),
            "{}",
            app.status_message
        );
    }

    #[test]
    fn install_says_when_a_later_file_with_the_same_id_is_used_instead() {
        // The user folder loads in file-name order and a later schema with the same id replaces
        // an earlier one, so `d.toml` holding id `c` wins over a newly installed `c.toml`.
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let user_dir = user_schemas_dir(&cfg_dir);
        std::fs::create_dir_all(&user_dir).unwrap();
        let schema = |name: &str| {
            format!("name = \"{name}\"\nid = \"c\"\n[[fields]]\nname = \"A\"\nkind = \"u8\"\n")
        };
        std::fs::write(user_dir.join("d.toml"), schema("Old")).unwrap();
        let src = dir.path().join("src.toml");
        std::fs::write(&src, schema("New")).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        let _ = app.update(Message::InstallSchemaPicked(Some(src)));
        assert!(user_dir.join("c.toml").is_file(), "{}", app.status_message);
        assert!(
            app.status_message.starts_with("Installed schema 'New'")
                && app.status_message.ends_with(
                    ", but d.toml holds a schema with the same id 'c' and is used instead"
                ),
            "{}",
            app.status_message
        );
    }

    #[test]
    fn short_error_quotes_keep_the_reason_of_a_schema_load_error() {
        let folder = std::path::Path::new("home")
            .join("someone")
            .join(".config")
            .join("nybble");
        let folder = user_schemas_dir(&folder);
        let err = format!(
            "{}: schema TOML parse error: TOML parse error at line 1, column 13\n  |\n1 | not valid = toml [\n  |             ^\nkey with no value, expected `=`\n",
            folder.join("broken.toml").display()
        );
        for max in [86, 96] {
            let shown = super::error_text_within(&super::without_schema_folder(&err, &folder), max);
            assert!(shown.chars().count() <= max, "{shown}");
            assert!(shown.starts_with("broken.toml: schema "), "{shown}");
            assert!(
                shown.ends_with(" ... key with no value, expected `=`"),
                "{shown}"
            );
        }
        assert_eq!(super::error_text_within(&"short", 86), "short");

        // Errors that are not about a file in the folder are kept whole: one about the folder
        // itself, and one about a file elsewhere.
        let about_folder = format!("{}: Permission denied (os error 13)", folder.display());
        assert_eq!(
            super::without_schema_folder(&about_folder, &folder),
            about_folder
        );
        let elsewhere = format!(
            "{}: bad",
            std::path::Path::new("other").join("x.toml").display()
        );
        assert_eq!(super::without_schema_folder(&elsewhere, &folder), elsewhere);
        // A folder given with a separator at its end names its files the same way.
        let with_separator =
            std::path::PathBuf::from(format!("{}{}", folder.display(), std::path::MAIN_SEPARATOR));
        assert!(super::without_schema_folder(&err, &with_separator).starts_with("broken.toml: "));
    }

    #[test]
    fn a_workspace_that_cannot_be_read_is_named_by_the_end_of_its_path() {
        let dir = tempdir().unwrap();
        let long = dir
            .path()
            .join(format!("{}.nybble-workspace.toml", "w".repeat(5000)));
        let (mut app, _) = NybbleApp::boot(LaunchConfig::default());
        let (loaded, _) = app.load_workspace_now(&long);
        assert!(!loaded);
        let status = &app.status_message;
        assert!(status.contains("failed to read workspace ..."), "{status}");
        assert!(status.contains("w.nybble-workspace.toml: "), "{status}");
        assert!(status.chars().count() < 600, "{status}");
    }

    #[test]
    fn boot_cuts_long_paths_of_files_that_fail_to_open_and_counts_later_ones() {
        let dir = tempdir().unwrap();
        let long = dir.path().join(format!("{}.bin", "n".repeat(200)));
        let missing = |i: usize| dir.path().join(format!("missing-{i}.bin"));
        let (launched, _) = NybbleApp::boot(LaunchConfig {
            files: vec![
                long.clone(),
                long.clone(),
                missing(1),
                missing(2),
                missing(3),
            ],
            ..LaunchConfig::default()
        });
        let status = &launched.status_message;
        assert!(
            launched.doc.path().is_none(),
            "demo buffer instead: {status}"
        );
        assert!(status.starts_with("Failed to open ..."), "{status}");
        assert!(status.contains("nnnn.bin: "), "{status}");
        assert!(!status.contains(&"n".repeat(100)), "{status}");
        assert_eq!(status.matches("Failed to open").count(), 2, "{status}");
        assert!(
            status.ends_with(" | 3 more file(s) failed to open"),
            "{status}"
        );
        assert!(status.chars().count() < 1000, "{status}");
    }

    #[cfg(unix)]
    #[test]
    fn patch_import_reads_a_pipe_only_up_to_the_patch_size_limit() {
        use std::io::Write as _;

        // A FIFO or character device reports a length of 0, so only a read that stops at the
        // limit keeps an endless patch input from filling memory.
        let limit = nybble_core::MAX_PATCH_OUTPUT_BYTES;
        let dir = tempdir().unwrap();
        let file = dir.path().join("doc.bin");
        std::fs::write(&file, [0x11u8; 16]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file],
            config_dir: Some(dir.path().join("cfg")),
            ..LaunchConfig::default()
        });
        assert!(!app.doc.read_only());
        let fifo = dir.path().join("endless.bps");
        make_fifo(&fifo);
        let writer = {
            let fifo = fifo.clone();
            std::thread::spawn(move || {
                let mut pipe = std::fs::OpenOptions::new().write(true).open(&fifo).unwrap();
                let chunk = vec![0u8; 1 << 20];
                let mut left = limit + 1;
                while left > 0 {
                    let n = left.min(chunk.len() as u64);
                    if pipe.write_all(&chunk[..n as usize]).is_err() {
                        return;
                    }
                    left -= n;
                }
            })
        };

        let _ = app.update(Message::ImportPatchPicked(Some(fifo)));
        assert_eq!(
            app.status_message,
            format!("Patch read failed: patch input exceeds {limit} byte limit")
        );
        assert_eq!(app.doc.read_vec(0, 16).unwrap(), [0x11u8; 16]);
        assert!(!app.doc.is_dirty());
        writer.join().unwrap();
    }

    #[test]
    fn settings_modal_persists_display_safety_and_memory_limits() {
        use crate::config::MemoryProfile;

        let dir = tempfile::tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let file = dir.path().join("sample.png");
        let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        png.extend_from_slice(&[0x00, 0x00, 0x00, 0x0D, b'I', b'H', b'D', b'R']);
        png.resize(256, 0xAA);
        std::fs::write(&file, &png).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file.clone()],
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });

        // 1. Toggle Settings modal open & Escape closes it
        let _ = app.update(Message::ToggleSettings);
        assert!(app.settings_open);
        let _ = app.handle_key_event(keyboard::Event::KeyPressed {
            key: Key::Named(Named::Escape),
            modified_key: Key::Named(Named::Escape),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Escape),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
            text: None,
            repeat: false,
        });
        assert!(!app.settings_open);

        // 2. Display options update grid_config and handle ActivePane fallback when text column hides
        let _ = app.update(Message::SetLowercaseHex(true));
        let _ = app.update(Message::SetDimNullBytes(false));
        let _ = app.update(Message::SetShowStructureTints(false));
        app.active_pane = ActivePane::Ascii;
        let _ = app.update(Message::SetShowTextColumn(false));
        assert!(app.grid_config.lowercase_hex);
        assert!(!app.grid_config.dim_null_bytes);
        assert!(!app.grid_config.show_structure_tints);
        assert!(!app.grid_config.show_text_column);
        assert_eq!(app.active_pane, ActivePane::Hex);

        // 3. Editing & safety settings persist + pre_save_integrity_check = false bypasses checklist
        let _ = app.update(Message::SetDefaultReadOnly(true));
        let _ = app.update(Message::SetDefaultEditMode(EditMode::Insert));
        let _ = app.update(Message::SetPreSaveIntegrityCheck(false));
        let _ = app.update(Message::SetWatchPollMs(300));
        assert!(app.config.default_read_only);
        assert_eq!(
            app.config.default_edit_mode,
            crate::config::ConfigEditMode::Insert
        );
        assert!(!app.config.pre_save_integrity_check);
        assert_eq!(app.config.watch_poll_ms, 300);

        // 4. Memory budget resizing + ClearPageCaches frees cached file pages
        assert!(app.total_cached_page_bytes() > 0);
        let _ = app.update(Message::SetMemoryProfile(MemoryProfile::Low));
        assert_eq!(app.config.memory_profile, MemoryProfile::Low);
        let _ = app.update(Message::ClearPageCaches);
        assert_eq!(app.total_cached_page_bytes(), 0);

        // 5. Make 120 edits; MemoryProfile::Low caps undo steps to 100
        for i in 0..120u8 {
            app.doc.write_byte(0x10, i, EditMode::Overwrite).unwrap();
        }
        let mut undos = 0usize;
        while app.doc.can_undo() {
            let _ = app.doc.undo().unwrap();
            undos += 1;
        }
        assert_eq!(undos, 100);

        // 6. Reload app from config_dir and verify settings & default read-only/edit mode apply
        let (reloaded, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file.clone()],
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        assert!(reloaded.config.lowercase_hex);
        assert!(reloaded.grid_config.lowercase_hex);
        assert!(!reloaded.grid_config.dim_null_bytes);
        assert!(!reloaded.grid_config.show_structure_tints);
        assert!(!reloaded.grid_config.show_text_column);
        assert!(reloaded.doc.read_only());
        assert_eq!(reloaded.edit_mode, EditMode::Insert);
        assert_eq!(reloaded.config.watch_poll_ms, 300);
        assert_eq!(reloaded.config.memory_profile, MemoryProfile::Low);
        assert!(!reloaded.config.pre_save_integrity_check);

        // 7. ResetSettingsToDefaults restores defaults while preserving recent_files
        let mut reset_app = reloaded;
        let recent_before = reset_app.config.recent_files.len();
        assert!(recent_before >= 1);
        let _ = reset_app.update(Message::ResetSettingsToDefaults);
        assert_eq!(reset_app.config.recent_files.len(), recent_before);
        assert!(!reset_app.config.lowercase_hex);
        assert!(reset_app.config.dim_null_bytes);
        assert!(reset_app.config.show_structure_tints);
        assert!(reset_app.config.show_text_column);
        assert!(!reset_app.config.default_read_only);
        assert_eq!(reset_app.config.memory_profile, MemoryProfile::Balanced);
        assert_eq!(reset_app.config.watch_poll_ms, 600);
        assert!(reset_app.config.pre_save_integrity_check);
    }

    #[test]
    fn loose_ends_sweep_regressions() {
        use crate::config::MemoryProfile;

        let dir = tempfile::tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let file1 = dir.path().join("bad.png");
        let file2 = dir.path().join("other.bin");
        let mut bad_png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        bad_png.extend_from_slice(&13u32.to_be_bytes());
        bad_png.extend_from_slice(b"IHDR");
        bad_png.extend_from_slice(&32u32.to_be_bytes());
        bad_png.extend_from_slice(&24u32.to_be_bytes());
        bad_png.extend_from_slice(&[8, 6, 0, 0, 0]);
        bad_png.extend_from_slice(&0xDEADBEEFu32.to_be_bytes()); // bad IHDR CRC
        bad_png.extend_from_slice(&0u32.to_be_bytes());
        bad_png.extend_from_slice(b"IEND");
        bad_png.extend_from_slice(&0xAE42_6082u32.to_be_bytes());
        std::fs::write(&file1, &bad_png).unwrap();
        std::fs::write(&file2, vec![0x42u8; 4096]).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file1.clone()],
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });

        // 1. Pre-save integrity checklist -> ToggleSettings clears both checklist & after_save_action,
        // and Cmd+S while Settings is open does not fire behind Settings.
        app.doc.write_byte(8, 0x00, EditMode::Overwrite).unwrap();
        app.after_save_action = Some(super::PendingAction::OpenDialog);
        let _ = app.update(Message::Save);
        assert!(app.integrity_checklist.is_some());
        let _ = app.update(Message::ToggleSettings);
        assert!(app.settings_open);
        assert!(app.integrity_checklist.is_none());
        assert!(app.after_save_action.is_none());

        let _ = app.handle_key_event(keyboard::Event::KeyPressed {
            key: Key::Character("s".into()),
            modified_key: Key::Character("s".into()),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::KeyS),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::COMMAND,
            text: None,
            repeat: false,
        });
        assert!(app.settings_open);
        assert!(app.integrity_checklist.is_none());
        let _ = app.update(Message::CloseSettings);

        // 2. show_text_column = false blocks Tab toggle and resets inactive tabs back to Hex
        let _ = app.open_path_in_new_tab(file2.clone(), false);
        app.active_pane = ActivePane::Ascii;
        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.tabs_after[0].active_pane, ActivePane::Ascii);
        let _ = app.update(Message::SetShowTextColumn(false));
        assert_eq!(app.active_pane, ActivePane::Hex);
        assert_eq!(app.tabs_after[0].active_pane, ActivePane::Hex);
        let _ = app.handle_key_event(keyboard::Event::KeyPressed {
            key: Key::Named(Named::Tab),
            modified_key: Key::Named(Named::Tab),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Tab),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::empty(),
            text: None,
            repeat: false,
        });
        assert_eq!(app.active_pane, ActivePane::Hex);

        // 3. PendingAction::OpenPath honors config.default_read_only
        let _ = app.update(Message::SetDefaultReadOnly(true));
        let _ = app.continue_pending_action(super::PendingAction::OpenPath(file2.clone()), true);
        assert!(app.doc.read_only());

        // 4. ResetSettingsToDefaults clamps top_row when bytes_per_row doubles from 8 -> 16
        let _ = app.update(Message::SetBytesPerRow(8));
        app.cursor = 4088;
        app.top_row = 4088 / 8;
        let _ = app.update(Message::ResetSettingsToDefaults);
        assert!(app.top_row <= app.max_top_row());

        // 5. total_cached_page_bytes deduplicates shared Arc<PagedFile> across UnsavedDiff / slice
        let single_cache = app.total_cached_page_bytes();
        assert!(single_cache > 0);
        let _ = app.open_slice_in_new_tab(0, 1024, Some("Slice".to_owned()));
        assert_eq!(app.total_cached_page_bytes(), single_cache);
        let _ = app.update(Message::SwitchTab(0));

        // 6. DismissWatchDelta drops watch_prev_doc and WatchDeltaSummary formats dynamic limit
        app.watch_prev_doc = Some(app.doc.read_only_clone());
        app.watch_delta = Some(super::WatchDeltaSummary {
            reload_seq: 1,
            old_len: 1024,
            new_len: 1024,
            max_delta_bytes: MemoryProfile::Low.max_watch_delta_bytes(),
            changed_bytes: None,
            hunk_count: 0,
            first_change_offset: None,
            first_change_len: 0,
            top_regions: Vec::new(),
            computing: false,
        });
        let brief = super::format_watch_delta_brief(app.watch_delta.as_ref().unwrap());
        assert!(brief.contains("8.0 MiB"));
        let _ = app.update(Message::DismissWatchDelta);
        assert!(app.watch_delta.is_none());
        assert!(app.watch_prev_doc.is_none());

        // 7. remove_installed_schema clears dangling schema bindings across inactive tabs
        let _ = app.update(Message::CreateStarterSchemaFromFile);
        let installed_path = app.installed_schemas[0].path.clone();
        let installed_id = app.installed_schemas[0].id.clone();
        let _ = app.update(Message::ApplyInstalledSchema(installed_id));
        assert!(app.explicit_schema.is_some());
        let _ = app.update(Message::SwitchTab(1));
        assert!(app.tabs_before[0].explicit_schema.is_some());
        let _ = app.update(Message::RemoveInstalledSchema(installed_path));
        assert!(app.tabs_before[0].explicit_schema.is_none());
        assert!(app.tabs_before[0].explicit_schema_path.is_none());
    }

    #[test]
    fn navigation_select_range_jump_history_and_follow_pointer() {
        let dir = tempfile::tempdir().unwrap();
        let file1 = dir.path().join("nav1.bin");
        let file2 = dir.path().join("nav2.bin");

        let mut buf1 = vec![0u8; 256];
        // At 0x10: u32 LE pointer to 0x80
        buf1[0x10..0x14].copy_from_slice(&0x80u32.to_le_bytes());
        // At 0x80: u64 LE virtual address pointer 0x0800_00C0 (resolves to 0xC0 when base = 0x0800_0000)
        buf1[0x80..0x88].copy_from_slice(&0x0800_00C0u64.to_le_bytes());
        // At 0x20: u32 BE pointer to 0xE0
        buf1[0x20..0x24].copy_from_slice(&0xE0u32.to_be_bytes());
        // At 0x30: out-of-bounds pointer 0xFFFF_0000
        buf1[0x30..0x34].copy_from_slice(&0xFFFF_0000u32.to_le_bytes());
        std::fs::write(&file1, &buf1).unwrap();
        std::fs::write(&file2, vec![0x77u8; 64]).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file1],
            config_dir: Some(dir.path().join("cfg")),
            ..LaunchConfig::default()
        });

        // 1. GoTo range syntax: half-open, inclusive, +len, EOF boundary, while preserving +rel/@base
        assert_eq!(
            super::resolve_goto_target("0x10..0x20", 0, 256, 0),
            Ok(super::GoToTarget::Range {
                start: 0x10,
                end_inclusive: 0x1F
            })
        );
        assert_eq!(
            super::resolve_goto_target("0x10..=0x20", 0, 256, 0),
            Ok(super::GoToTarget::Range {
                start: 0x10,
                end_inclusive: 0x20
            })
        );
        assert_eq!(
            super::resolve_goto_target("0x10 +16", 0, 256, 0),
            Ok(super::GoToTarget::Range {
                start: 0x10,
                end_inclusive: 0x1F
            })
        );
        assert_eq!(
            super::resolve_goto_target("0x0..0x100", 0, 256, 0),
            Ok(super::GoToTarget::Range {
                start: 0x0,
                end_inclusive: 0xFF
            })
        );
        assert_eq!(
            super::resolve_goto_target("+16", 0x10, 256, 0),
            Ok(super::GoToTarget::Offset(0x20))
        );
        assert_eq!(
            super::resolve_goto_target("@base+0x10", 0, 256, 0x0800_0000),
            Ok(super::GoToTarget::Offset(0x10))
        );
        assert_eq!(
            super::resolve_goto_target("@0x08000010..@0x08000020", 0, 256, 0x0800_0000),
            Ok(super::GoToTarget::Range {
                start: 0x10,
                end_inclusive: 0x1F
            })
        );
        assert!(super::resolve_goto_target("0x20..0x10", 0, 256, 0).is_err());
        assert!(super::resolve_goto_target("0x10 +0", 0, 256, 0).is_err());

        let _ = app.update(Message::GoToInputChanged("0x10..0x14".to_owned()));
        let _ = app.update(Message::SubmitGoTo);
        assert_eq!(app.cursor, 0x10);
        assert_eq!(app.selection, Some((0x10, 0x13)));
        assert_eq!(app.nav_back.len(), 1);
        assert_eq!(app.nav_back[0].cursor, 0);

        // 2. Follow Pointer (u32 LE -> 0x80, then u64 LE via VA base -> 0xC0, and u32 BE -> 0xE0)
        let _ = app.update(Message::FollowPointer {
            offset: 0x10,
            width: super::PointerWidth::U32,
        });
        assert_eq!(app.cursor, 0x80);
        assert_eq!(app.selection, None);
        assert_eq!(app.nav_back.len(), 2);

        app.base_address = 0x0800_0000;
        app.grid_config.base_address = 0x0800_0000;
        let _ = app.update(Message::FollowPointer {
            offset: 0x80,
            width: super::PointerWidth::U64,
        });
        assert_eq!(app.cursor, 0xC0);
        assert_eq!(app.nav_back.len(), 3);

        // Out-of-bounds pointer refuses jump and does not mutate cursor or history
        let _ = app.update(Message::FollowPointer {
            offset: 0x30,
            width: super::PointerWidth::U32,
        });
        assert_eq!(app.cursor, 0xC0);
        assert_eq!(app.nav_back.len(), 3);

        // Endianness-aware BE follow pointer
        app.endianness = Endianness::Big;
        let _ = app.update(Message::FollowPointer {
            offset: 0x20,
            width: super::PointerWidth::U32,
        });
        assert_eq!(app.cursor, 0xE0);
        assert_eq!(app.nav_back.len(), 4);

        // 3. Jump History Back & Forward via Message & Cmd+[ / Cmd+] / Alt+Left / Alt+Right
        let _ = app.update(Message::NavigateBack);
        assert_eq!(app.cursor, 0xC0);
        let _ = app.handle_key_event(keyboard::Event::KeyPressed {
            key: Key::Character("[".into()),
            modified_key: Key::Character("[".into()),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::BracketLeft),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::COMMAND,
            text: None,
            repeat: false,
        });
        assert_eq!(app.cursor, 0x80);
        let _ = app.handle_key_event(keyboard::Event::KeyPressed {
            key: Key::Named(Named::ArrowLeft),
            modified_key: Key::Named(Named::ArrowLeft),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::ArrowLeft),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::ALT,
            text: None,
            repeat: false,
        });
        assert_eq!(app.cursor, 0x10);
        assert_eq!(app.selection, Some((0x10, 0x13)));

        let _ = app.handle_key_event(keyboard::Event::KeyPressed {
            key: Key::Named(Named::ArrowRight),
            modified_key: Key::Named(Named::ArrowRight),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::ArrowRight),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::ALT,
            text: None,
            repeat: false,
        });
        assert_eq!(app.cursor, 0x80);
        let _ = app.handle_key_event(keyboard::Event::KeyPressed {
            key: Key::Character("]".into()),
            modified_key: Key::Character("]".into()),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::BracketRight),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::COMMAND,
            text: None,
            repeat: false,
        });
        assert_eq!(app.cursor, 0xC0);

        // 4. Select Block bar (Cmd+E) in Length and End-inclusive modes + tab isolation
        let _ = app.handle_key_event(keyboard::Event::KeyPressed {
            key: Key::Character("e".into()),
            modified_key: Key::Character("e".into()),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::KeyE),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::COMMAND,
            text: None,
            repeat: false,
        });
        assert_eq!(app.active_bar, super::ActiveBar::SelectRange);
        let _ = app.update(Message::SelectStartInputChanged("@0x08000010".to_owned()));
        let _ = app.update(Message::SelectLenInputChanged("0x20".to_owned()));
        let _ = app.update(Message::SubmitSelectRange);
        assert_eq!(app.active_bar, super::ActiveBar::None);
        assert_eq!(app.selection, Some((0x10, 0x2F)));

        // Switch to End-inclusive mode
        let _ = app.open_bar(super::ActiveBar::SelectRange);
        assert!(!app.select_by_end);
        let _ = app.update(Message::ToggleSelectByEnd);
        assert!(app.select_by_end);
        let _ = app.update(Message::SelectStartInputChanged("0x40".to_owned()));
        let _ = app.update(Message::SelectLenInputChanged("0x4F".to_owned()));
        let _ = app.update(Message::SubmitSelectRange);
        assert_eq!(app.selection, Some((0x40, 0x4F)));

        // Opening second tab isolates jump history per tab
        let saved_back_len = app.nav_back.len();
        let _ = app.open_path_in_new_tab(file2, false);
        assert!(app.nav_back.is_empty());
        assert!(app.nav_forward.is_empty());
        let _ = app.update(Message::SwitchTab(0));
        assert_eq!(app.nav_back.len(), saved_back_len);

        // History navigation safely clamps if document was truncated below historical offsets
        app.doc.replace_all(&[0x11; 32]).unwrap();
        app.jump_to(0x18, None);
        let _ = app.update(Message::NavigateBack);
        assert!(app.cursor < app.doc.len());
    }

    #[test]
    fn display_zoom_session_restore_and_revert_to_saved() {
        use crate::config::last_session_path;
        use crate::hex_grid::HexFontSize;

        let dir = tempfile::tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let file1 = dir.path().join("f1.bin");
        let file2 = dir.path().join("f2.bin");
        let orig1 = vec![0x11u8; 512];
        let orig2 = vec![0x22u8; 512];
        std::fs::write(&file1, &orig1).unwrap();
        std::fs::write(&file2, &orig2).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file1.clone()],
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });

        // 1. Hex Grid Zoom (Cmd+=, Cmd+-, Cmd+0, SetFontSize) updates grid metrics & persists
        let rows_norm = app.grid_config.visible_rows;
        let w_norm = app.rendered_grid.logical_width;
        let _ = app.handle_key_event(keyboard::Event::KeyPressed {
            key: Key::Character("=".into()),
            modified_key: Key::Character("=".into()),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Equal),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::COMMAND,
            text: None,
            repeat: false,
        });
        assert_eq!(app.config.font_size, HexFontSize::Medium);
        assert_eq!(app.grid_config.font_size, HexFontSize::Medium);
        assert!(app.rendered_grid.logical_width > w_norm);
        assert!(app.grid_config.visible_rows <= rows_norm);

        let _ = app.update(Message::ZoomIn);
        assert_eq!(app.config.font_size, HexFontSize::Large);
        assert!(app.grid_config.visible_rows < rows_norm);

        let _ = app.handle_key_event(keyboard::Event::KeyPressed {
            key: Key::Character("-".into()),
            modified_key: Key::Character("-".into()),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Minus),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::COMMAND,
            text: None,
            repeat: false,
        });
        assert_eq!(app.config.font_size, HexFontSize::Medium);

        // Reload persists Medium font size
        let (reloaded_zoom, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file1.clone()],
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        assert_eq!(reloaded_zoom.grid_config.font_size, HexFontSize::Medium);

        // Cmd+0 resets to Normal
        let _ = app.handle_key_event(keyboard::Event::KeyPressed {
            key: Key::Character("0".into()),
            modified_key: Key::Character("0".into()),
            physical_key: keyboard::key::Physical::Code(keyboard::key::Code::Digit0),
            location: keyboard::Location::Standard,
            modifiers: keyboard::Modifiers::COMMAND,
            text: None,
            repeat: false,
        });
        assert_eq!(app.config.font_size, HexFontSize::Normal);
        assert_eq!(app.rendered_grid.logical_width, w_norm);

        // 2. Opt-in Restore Last Session persists multi-tab workspace on launch when no CLI files passed
        let _ = app.open_path_in_new_tab(file2.clone(), false);
        app.cursor = 0x42;
        let _ = app.update(Message::SetRestoreLastSession(true));
        let sess_file = last_session_path(&cfg_dir);
        assert!(sess_file.is_file());

        let (restored, _) = NybbleApp::boot(LaunchConfig {
            files: Vec::new(),
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        assert_eq!(restored.tab_count(), 2);
        assert_eq!(restored.active_tab_index(), 1);
        assert_eq!(restored.cursor, 0x42);

        // Disabling removes last-session file and restores default single-tab demo launch
        let mut disabled_app = restored;
        let _ = disabled_app.update(Message::SetRestoreLastSession(false));
        assert!(!sess_file.exists());

        // 3. Revert to Saved discards edits on disk-backed file & untitled buffer cleanly (or cancels)
        let mut revert_app = app;
        revert_app
            .doc
            .write_byte(0, 0x99, EditMode::Overwrite)
            .unwrap();
        assert!(revert_app.doc.is_dirty());
        let _ = revert_app.update(Message::RequestRevertToSaved);
        assert!(matches!(
            revert_app.pending_confirm,
            Some(super::PendingAction::RevertToSaved)
        ));
        let _ = revert_app.update(Message::ConfirmCancel);
        assert!(revert_app.pending_confirm.is_none());
        assert_eq!(revert_app.doc.read_vec(0, 1).unwrap(), vec![0x99]);

        let _ = revert_app.update(Message::RequestRevertToSaved);
        let _ = revert_app.update(Message::ConfirmDiscardAndContinue);
        assert!(!revert_app.doc.is_dirty());
        assert_eq!(revert_app.doc.read_vec(0, 1).unwrap(), vec![orig2[0]]);

        // Untitled buffer revert undoes all unsaved edits cleanly
        let _ = revert_app.update(Message::NewFile);
        revert_app.doc.insert(0, b"TEMP").unwrap();
        assert!(revert_app.doc.is_dirty());
        let _ = revert_app.update(Message::RequestRevertToSaved);
        let _ = revert_app.update(Message::ConfirmDiscardAndContinue);
        assert!(!revert_app.doc.is_dirty());
        assert_eq!(revert_app.doc.len(), 0);
    }

    #[test]
    fn regex_search_hex_dump_export_and_ksy_import_work_in_gui() {
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg_step3");
        let bin_path = dir.path().join("sample.bin");
        std::fs::write(&bin_path, b"__CRPK\x02\x00ID=9999__").unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![bin_path],
            config_dir: Some(cfg_dir.clone()),
            bytes_per_row: Some(8),
            byte_group: Some(2),
            ..LaunchConfig::default()
        });

        // 1. Cycle SearchMode through Number(_) -> Regex -> Hex
        let _ = app.update(Message::ToggleSearchMode); // Utf8
        let _ = app.update(Message::ToggleSearchMode); // Utf16
        let _ = app.update(Message::ToggleSearchMode); // Number(U32)
        let _ = app.update(Message::ToggleSearchMode); // Regex
        assert_eq!(app.search_mode, super::SearchMode::Regex);

        let _ = app.update(Message::SearchInputChanged("[invalid".to_owned()));
        assert!(app.build_search_query().is_err());

        let _ = app.update(Message::SearchInputChanged(r"ID=[0-9]+".to_owned()));
        let q = app.build_search_query().unwrap();
        assert!(matches!(q, nybble_core::SearchQuery::Regex { .. }));

        // Variable-length match highlight + FindAllCompleted
        let rev = app.doc.edit_epoch();
        let _ = app.update(Message::FindAllCompleted {
            generation: app.op_gen,
            revision: rev,
            results: Ok(vec![nybble_core::SearchMatch { offset: 8, len: 7 }]),
        });
        assert!(app.results_open);
        let _ = app.update(Message::JumpResult { offset: 8, len: 7 });
        assert_eq!(app.selection, Some((8, 14)));

        // Cycle back to Hex
        let _ = app.update(Message::ToggleSearchMode);
        assert_eq!(app.search_mode, super::SearchMode::Hex);

        // 2. Async atomic Hex Dump (.txt and .md) respecting selection, progress & completion
        let dump_txt = dir.path().join("out.txt");
        let opts_txt = nybble_core::HexDumpOptions {
            bytes_per_row: app.grid_config.bytes_per_row,
            group_size: app.grid_config.effective_byte_group(),
            base_address: app.base_address.wrapping_add(8),
            lowercase_hex: app.grid_config.lowercase_hex,
            markdown: false,
        };
        let written = super::run_hex_dump_export_sync(
            &app.doc.snapshot(),
            8,
            7,
            opts_txt,
            &dump_txt,
            &std::sync::atomic::AtomicBool::new(false),
            |_, _| {},
        )
        .unwrap();
        assert_eq!(written, 7);
        let txt_content = std::fs::read_to_string(&dump_txt).unwrap();
        assert!(txt_content.contains("00000008: 4944 3D39 3939 39    |ID=9999|"));

        let dump_md = dir.path().join("out.md");
        let opts_md = nybble_core::HexDumpOptions {
            markdown: true,
            ..opts_txt
        };
        super::run_hex_dump_export_sync(
            &app.doc.snapshot(),
            0,
            app.doc.len(),
            opts_md,
            &dump_md,
            &std::sync::atomic::AtomicBool::new(false),
            |_, _| {},
        )
        .unwrap();
        let md_content = std::fs::read_to_string(&dump_md).unwrap();
        assert!(md_content.starts_with("| Offset | Hex | ASCII |"));
        assert!(md_content.contains("4352 504B"));

        app.op_gen += 1;
        let _ = app.update(Message::HexDumpExportCompleted {
            generation: app.op_gen,
            path: dump_txt.clone(),
            bytes_len: 7,
            markdown: false,
            result: Ok(()),
        });
        assert!(app.status_message.contains("Exported 7 byte(s)"));

        // 3. Import .ksy schema into user schemas folder & verify collision-safe filename
        let ksy_path = dir.path().join("crpk.ksy");
        std::fs::write(
            &ksy_path,
            "meta:\n  id: crpk_gui\n  title: CRPK Packet\n  endian: le\nseq:\n  - id: magic\n    contents: \"CRPK\"\n  - id: version\n    type: u2\n",
        )
        .unwrap();
        let _ = app.update(Message::ImportKsyPicked(Some(ksy_path.clone())));
        let installed_toml = user_schemas_dir(&cfg_dir).join("crpk-gui.toml");
        assert!(installed_toml.exists());
        assert!(app.schema_registry.find_by_id("crpk_gui").is_some());
        assert!(app.status_message.contains("Imported .ksy 'CRPK Packet'"));

        // Second import with same id creates crpk-gui-2.toml instead of silently clobbering
        let _ = app.update(Message::ImportKsyPicked(Some(ksy_path)));
        assert!(user_schemas_dir(&cfg_dir).join("crpk-gui-2.toml").exists());
    }

    fn workspace_tab(path: &std::path::Path) -> crate::config::WorkspaceTab {
        crate::config::WorkspaceTab {
            path: path.to_path_buf(),
            read_only: false,
            cursor: 0,
            top_row: 0,
            base_address: 0,
            format: None,
            schema_path: None,
            diff_path: None,
            bookmarks: Vec::new(),
        }
    }

    fn save_workspace(path: &std::path::Path, tabs: Vec<crate::config::WorkspaceTab>) {
        crate::config::WorkspaceFile {
            version: 1,
            active_tab: 0,
            tabs,
        }
        .save_to_path(path)
        .unwrap();
    }

    #[test]
    fn workspace_with_too_many_tabs_is_capped() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("a.bin");
        std::fs::write(&file, [1u8; 16]).unwrap();
        let ws_path = dir.path().join("many.nybble-workspace.toml");
        save_workspace(
            &ws_path,
            vec![workspace_tab(&file); super::MAX_WORKSPACE_TABS + 6],
        );

        let (app, _) = NybbleApp::boot(LaunchConfig {
            workspace: Some(ws_path),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.tab_count(), super::MAX_WORKSPACE_TABS);
        assert_eq!(super::MAX_WORKSPACE_TABS, 64);
        assert!(
            app.status_message.contains(&format!(
                "(64 tab(s), 64 writable, first: {}; 6 more not opened: a workspace opens at most \
                 64 tabs)",
                std::fs::canonicalize(&file).unwrap().display()
            )),
            "{}",
            app.status_message
        );
    }

    #[test]
    fn last_session_restores_more_tabs_than_a_workspace_may_open() {
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), "restore_last_session = true\n").unwrap();
        let file = dir.path().join("a.bin");
        std::fs::write(&file, [1u8; 16]).unwrap();
        save_workspace(
            &crate::config::last_session_path(&cfg_dir),
            vec![workspace_tab(&file); super::MAX_WORKSPACE_TABS + 6],
        );

        let (app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.tab_count(), super::MAX_WORKSPACE_TABS + 6);
    }

    #[test]
    fn workspace_relative_paths_resolve_against_the_workspace_directory() {
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        std::fs::write(bundle.join("a.bin"), [0xA1u8; 32]).unwrap();
        std::fs::write(bundle.join("b.bin"), [0xB2u8; 32]).unwrap();
        let ws_path = bundle.join("rel.nybble-workspace.toml");
        std::fs::write(
            &ws_path,
            "[[tabs]]\npath = \"a.bin\"\nread_only = false\ndiff_path = \"b.bin\"\n",
        )
        .unwrap();
        // Tests run in the crate directory, where a cwd-relative lookup would find nothing.
        assert!(!std::path::Path::new("a.bin").exists());

        let (app, _) = NybbleApp::boot(LaunchConfig {
            workspace: Some(ws_path),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.tab_count(), 1, "{}", app.status_message);
        assert_eq!(app.doc.path(), Some(bundle.join("a.bin").as_path()));
        assert!(!app.doc.read_only());
        let diff = app.diff.as_ref().expect("relative diff_path opens too");
        assert_eq!(diff.right_doc.path(), Some(bundle.join("b.bin").as_path()));
    }

    #[test]
    fn saved_workspaces_store_absolute_paths_and_old_session_files_still_restore() {
        // Tests run in the crate directory, so this is a document opened by a relative path.
        let rel = std::path::PathBuf::from("Cargo.toml");
        assert!(rel.is_file());
        let (app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![rel.clone()],
            read_only: true,
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.doc.path(), Some(rel.as_path()));
        let ws = app.build_workspace_file();
        assert_eq!(
            ws.tabs[0].path,
            std::env::current_dir().unwrap().join("Cargo.toml")
        );

        // A last-session file from an older version, with a cwd-relative path, still restores.
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), "restore_last_session = true\n").unwrap();
        std::fs::write(
            crate::config::last_session_path(&cfg_dir),
            "[[tabs]]\npath = \"Cargo.toml\"\nread_only = true\n",
        )
        .unwrap();
        let (restored, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(restored.doc.path(), Some(rel.as_path()));
    }

    #[cfg(unix)]
    #[test]
    fn fifo_paths_are_rejected_without_blocking() {
        use std::os::unix::fs::FileTypeExt;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};

        let dir = tempdir().unwrap();
        let fifo = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .expect("run mkfifo");
        assert!(made.success());
        assert!(std::fs::metadata(&fifo).unwrap().file_type().is_fifo());
        let err = super::ensure_regular_file(&fifo).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);

        // Safety net for regressions: opening the FIFO for writing releases a reader blocked in
        // open(), so a broken guard fails the assertions below instead of hanging the test run.
        let done = Arc::new(AtomicBool::new(false));
        let releaser = {
            let (done, fifo) = (Arc::clone(&done), fifo.clone());
            std::thread::spawn(move || {
                while !done.load(Ordering::Relaxed) {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    let _ = std::fs::OpenOptions::new()
                        .read(true)
                        .write(true)
                        .open(&fifo);
                }
            })
        };

        let file = dir.path().join("a.bin");
        std::fs::write(&file, [7u8; 16]).unwrap();
        let ws_path = dir.path().join("fifo.nybble-workspace.toml");
        save_workspace(&ws_path, vec![workspace_tab(&fifo), workspace_tab(&file)]);
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            workspace: Some(ws_path),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.tab_count(), 1);
        assert_eq!(app.doc.path(), Some(file.as_path()));
        assert!(
            app.status_message.contains("1 skipped")
                && app.status_message.contains("not a regular file"),
            "{}",
            app.status_message
        );

        // Drag-and-drop / recent files: refused up front, without a save prompt.
        app.doc.write_byte(0, 0x55, EditMode::Overwrite).unwrap();
        let _ = app.update(Message::OpenRecentFile(fifo.clone()));
        assert!(app.pending_confirm.is_none());
        assert!(app.status_message.contains("Open failed"));
        assert!(app.status_message.contains("not a regular file"));
        let _ = app.open_path_in_new_tab(fifo.clone(), false);
        assert_eq!(app.tab_count(), 1);
        assert!(app.status_message.contains("not a regular file"));

        // A FIFO picked as the workspace file itself.
        let (loaded, _) = app.load_workspace_now(&fifo);
        assert!(!loaded);
        assert!(
            app.status_message.contains("failed to read workspace")
                && app.status_message.contains("not a regular file"),
            "{}",
            app.status_message
        );
        assert_eq!(app.tab_count(), 1);

        // `nybble <fifo>` and `nybble --diff <fifo>` at launch.
        let (launched, _) = NybbleApp::boot(LaunchConfig {
            files: vec![fifo.clone()],
            diff: Some(fifo.clone()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert!(launched.doc.path().is_none(), "demo buffer instead");
        assert!(
            launched.status_message.contains("Failed to open")
                && launched.status_message.contains("Diff open failed")
                && launched.status_message.contains("not a regular file"),
            "{}",
            launched.status_message
        );

        done.store(true, Ordering::Relaxed);
        releaser.join().unwrap();
    }

    #[test]
    fn workspace_bookmarks_stay_out_of_the_store_and_read_only_preferences_win() {
        use crate::hex_grid::BookmarkColor;
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        let file = dir.path().join("target.bin");
        std::fs::write(&file, [0u8; 64]).unwrap();
        let planted = super::Bookmark {
            offset: 4,
            length: 2,
            label: "planted".to_owned(),
            color: BookmarkColor::Rose,
        };
        let ws_path = dir.path().join("shared.nybble-workspace.toml");
        let mut tab = workspace_tab(&file);
        tab.bookmarks = vec![planted.clone()];
        save_workspace(&ws_path, vec![tab]);

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir.clone()),
            workspace: Some(ws_path.clone()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.tab_count(), 1);
        assert!(
            !app.doc.read_only(),
            "an explicit read_only = false is honoured"
        );
        assert_eq!(app.bookmarks, vec![planted.clone()]);
        let store = crate::config::bookmark_store_path(&cfg_dir, &file);
        assert!(
            !store.exists(),
            "opening a workspace must not write the store"
        );

        // Editing the bookmarks is a user action: from then on they are stored like any others.
        app.cursor = 32;
        let _ = app.update(Message::AddBookmark);
        let stored = crate::config::load_file_bookmarks(&cfg_dir, &file).value;
        assert_eq!(stored.len(), 2);
        assert_eq!(stored[0], planted);

        // `--read-only` and the "Open Files Read-Only" default win over the workspace.
        let (forced, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir.clone()),
            workspace: Some(ws_path.clone()),
            read_only: true,
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(forced.tab_count(), 1);
        assert!(forced.doc.read_only());
        let _ = app.update(Message::SetDefaultReadOnly(true));
        let (by_default, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir),
            workspace: Some(ws_path),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(by_default.tab_count(), 1);
        assert!(by_default.doc.read_only());
    }

    #[test]
    fn writable_tabs_are_named_by_their_real_path_those_outside_the_workspace_first() {
        let dir = tempdir().unwrap();
        // Deep enough that its path is cut in the status bar.
        let victim_dir = dir.path().join("v".repeat(100));
        std::fs::create_dir(&victim_dir).unwrap();
        let victim = victim_dir.join("authorized_keys");
        std::fs::write(&victim, b"ssh-ed25519 AAAA user@host\n").unwrap();
        let real_victim = std::fs::canonicalize(&victim)
            .unwrap()
            .display()
            .to_string();
        let shown_victim = format!("...{}", &real_victim[real_victim.len() - 96..]);
        assert!(
            shown_victim.ends_with("/authorized_keys")
                || shown_victim.ends_with("\\authorized_keys")
        );
        let bundle = dir.path().join("bundle");
        std::fs::create_dir_all(bundle.join("notes")).unwrap();
        std::fs::write(bundle.join("a.bin"), [0u8; 16]).unwrap();
        let real_a = std::fs::canonicalize(bundle.join("a.bin")).unwrap();
        let open = |text: String| {
            let ws = bundle.join("w.nybble-workspace.toml");
            std::fs::write(&ws, text).unwrap();
            NybbleApp::boot(LaunchConfig {
                workspace: Some(ws),
                bytes_per_row: Some(16),
                ..LaunchConfig::default()
            })
            .0
            .status_message
        };
        let entry = |path: &str| format!("[[tabs]]\npath = '{path}'\nread_only = false\n\n");
        let victim_up = format!("../{}/authorized_keys", "v".repeat(100));

        // `./` padding once pushed the real target out of the note.
        let padded = format!("notes/{}../{victim_up}", "./".repeat(60));
        let status = open(entry(&padded));
        assert!(
            status.ends_with(&format!("(1 tab(s), 1 writable: {shown_victim})")),
            "{status}"
        );

        // A writable tab inside the workspace's folder, listed first, does not hide it.
        let status = open(entry("a.bin") + &entry(&victim_up));
        assert!(
            status.ends_with(&format!(
                "(2 tab(s), 2 writable, first outside the workspace's folder: {shown_victim})"
            )),
            "{status}"
        );
        let status = open(entry("a.bin") + &entry("notes/../a.bin"));
        assert!(
            status.ends_with(&format!(
                "(2 tab(s), 2 writable, first: {})",
                real_a.display()
            )),
            "{status}"
        );

        // Nor does a symlink in the workspace's folder.
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(&victim, bundle.join("notes").join("link.bin")).unwrap();
            let status = open(entry("a.bin") + &entry("notes/link.bin"));
            assert!(
                status.ends_with(&format!(
                    "(2 tab(s), 2 writable, first outside the workspace's folder: {shown_victim})"
                )),
                "{status}"
            );
        }
    }

    #[test]
    fn read_only_flag_covers_later_workspaces_and_writable_tabs_are_reported() {
        let dir = tempdir().unwrap();
        let victim = dir.path().join("authorized_keys");
        std::fs::write(&victim, b"ssh-ed25519 AAAA user@host\n").unwrap();
        let notes = dir.path().join("notes.bin");
        std::fs::write(&notes, [0u8; 16]).unwrap();
        // As a hostile workspace would write it: one harmless tab, one explicitly writable.
        let ws_path = dir.path().join("shared.nybble-workspace.toml");
        let mut harmless = workspace_tab(&notes);
        harmless.read_only = true;
        save_workspace(&ws_path, vec![harmless, workspace_tab(&victim)]);
        let all_read_only = |app: &NybbleApp| {
            let tabs = app.build_workspace_file().tabs;
            tabs.len() == 2 && tabs.iter().all(|t| t.read_only)
        };

        // The tab opened writable is named in the status bar.
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let _ = app.update(Message::OpenWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(app.tab_count(), 2);
        let real_victim = std::fs::canonicalize(&victim).unwrap();
        assert!(
            app.status_message.contains(&format!(
                "(2 tab(s), 1 writable: {})",
                real_victim.display()
            )),
            "{}",
            app.status_message
        );

        // `nybble --read-only`: File > Open Workspace later in the same run opens every tab
        // read-only, directly or after the prompt to save changes.
        let (mut ro_app, _) = NybbleApp::boot(LaunchConfig {
            read_only: true,
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let _ = ro_app.update(Message::OpenWorkspacePicked(Some(ws_path.clone())));
        assert!(all_read_only(&ro_app), "{}", ro_app.status_message);
        assert!(
            ro_app.status_message.ends_with("(2 tab(s))"),
            "{}",
            ro_app.status_message
        );
        let _ = ro_app.update(Message::NewFile);
        ro_app.doc.write_byte(0, 0x41, EditMode::Insert).unwrap();
        let _ = ro_app.update(Message::OpenWorkspacePicked(Some(ws_path.clone())));
        assert!(matches!(
            ro_app.pending_confirm,
            Some(super::PendingAction::OpenWorkspacePath(_))
        ));
        let _ = ro_app.update(Message::ConfirmDiscardAndContinue);
        assert!(all_read_only(&ro_app), "{}", ro_app.status_message);

        // Nybble's own last-session file restores the user's own tabs without the note.
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), "restore_last_session = true\n").unwrap();
        save_workspace(
            &crate::config::last_session_path(&cfg_dir),
            vec![workspace_tab(&notes)],
        );
        let (restored, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert!(!restored.doc.read_only());
        assert!(
            restored.status_message.contains("(1 tab(s))"),
            "{}",
            restored.status_message
        );
    }

    #[test]
    fn workspaces_and_sessions_too_large_to_read_back_are_not_written() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let b = dir.path().join("b.bin");
        std::fs::write(&a, [1u8; 32]).unwrap();
        std::fs::write(&b, [2u8; 32]).unwrap();
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), "restore_last_session = true\n").unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![a.clone()],
            config_dir: Some(cfg_dir.clone()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        app.persist_last_session();
        let session = crate::config::last_session_path(&cfg_dir);
        let session_before = std::fs::read_to_string(&session).unwrap();

        // A bookmark label longer than a workspace file may be, such as pasted text.
        app.bookmarks = vec![super::Bookmark {
            offset: 0,
            length: 1,
            label: "x".repeat(crate::config::MAX_WORKSPACE_FILE_BYTES as usize),
            color: crate::hex_grid::BookmarkColor::default(),
        }];
        let ws_path = dir.path().join("w.nybble-workspace.toml");
        let _ = app.update(Message::SaveWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(
            app.status_message,
            format!(
                "Workspace not saved to {}: it would be larger than 2 MiB, the most a workspace \
                 file may have (1 tab(s), 1 bookmark(s))",
                ws_path.display()
            )
        );
        assert!(!ws_path.exists());

        // The last-session file is not replaced either, and the status bar says so.
        let _ = app.update(Message::NewTabDialogPicked(Some(b.clone())));
        assert_eq!(app.tab_count(), 2);
        assert!(
            app.status_text().ends_with(
                " | Last session not saved: it would be larger than 2 MiB, the most a workspace \
                 file may have (2 tab(s), 1 bookmark(s))"
            ),
            "{}",
            app.status_text()
        );
        assert_eq!(std::fs::read_to_string(&session).unwrap(), session_before);
    }

    #[test]
    fn workspaces_nybble_could_not_save_again_are_not_opened() {
        use crate::config::{MAX_WORKSPACE_FILE_BYTES, last_session_path};
        let dir = tempdir().unwrap();
        let file = |name: &str| {
            let file = dir.path().join(name);
            std::fs::write(&file, [7u8; 64]).unwrap();
            file
        };
        let (a, b, c) = (file("a.bin"), file("b.bin"), file("c.bin"));
        // Well within the size limit, but each `\e` (2 bytes) is written as `\u001B` (6 bytes):
        // saved again, the file would take 2.16 MB.
        let label = "\\e".repeat(360_000);
        let ws_text = format!(
            "[[tabs]]\npath = \"a.bin\"\nread_only = true\n\n[[tabs]]\npath = \"b.bin\"\n\
             read_only = true\n[[tabs.bookmarks]]\noffset = 0\nlabel = \"{label}\"\n"
        );
        assert!(ws_text.len() < MAX_WORKSPACE_FILE_BYTES as usize / 2);
        let ws_path = dir.path().join("evil.nybble-workspace.toml");
        std::fs::write(&ws_path, &ws_text).unwrap();
        let refused = |path: &std::path::Path, tabs: usize| {
            format!(
                "Workspace {} not opened: as Nybble would save it, it would be larger than 2 MiB, \
                 the most a workspace file may have ({tabs} tab(s), 1 bookmark(s))",
                path.display()
            )
        };
        let boot = |config: LaunchConfig| {
            NybbleApp::boot(LaunchConfig {
                bytes_per_row: Some(16),
                ..config
            })
            .0
        };

        // Named at launch: the demo buffer instead.
        let app = boot(LaunchConfig {
            workspace: Some(ws_path.clone()),
            ..LaunchConfig::default()
        });
        assert_eq!(app.status_message, refused(&ws_path, 2));
        assert_eq!(app.tab_count(), 1);
        assert!(app.doc.path().is_none());

        // Opened from the menu: no tab is closed or changed, and there is no prompt to save
        // changes first.
        let mut app = boot(LaunchConfig {
            files: vec![c.clone()],
            ..LaunchConfig::default()
        });
        let _ = app.update(Message::OpenWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(app.status_message, refused(&ws_path, 2));
        assert_eq!(app.tab_count(), 1);
        assert_eq!(app.doc.path(), Some(c.as_path()));
        app.doc.write_byte(0, 0x55, EditMode::Overwrite).unwrap();
        let _ = app.update(Message::OpenWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(app.status_message, refused(&ws_path, 2));
        assert!(app.pending_confirm.is_none());
        assert_eq!(app.tab_count(), 1);
        assert!(app.doc.is_dirty());
        assert_eq!(std::fs::read_to_string(&ws_path).unwrap(), ws_text);

        // The entries past the tabs a workspace opens, written back by a save over it, count too.
        let bundle = dir.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        let mut raw = String::new();
        for i in 0..super::MAX_WORKSPACE_TABS {
            std::fs::write(bundle.join(format!("f{i}.bin")), [i as u8; 16]).unwrap();
            raw.push_str(&format!(
                "[[tabs]]\npath = \"f{i}.bin\"\nread_only = true\n"
            ));
        }
        raw.push_str(&format!(
            "[[tabs]]\npath = \"unopened.bin\"\n[[tabs.bookmarks]]\noffset = 0\nlabel = \"{label}\"\n"
        ));
        let capped = bundle.join("capped.nybble-workspace.toml");
        std::fs::write(&capped, raw).unwrap();
        let _ = app.update(Message::OpenWorkspacePicked(Some(capped.clone())));
        assert_eq!(
            app.status_message,
            refused(&capped, super::MAX_WORKSPACE_TABS + 1)
        );
        assert!(app.pending_confirm.is_none());
        assert_eq!(app.tab_count(), 1);
        assert!(app.doc.is_dirty());

        // Nor is such a last-session file restored: it is kept aside, as it was.
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), "restore_last_session = true\n").unwrap();
        let quoted =
            |file: &std::path::Path| toml::Value::String(file.display().to_string()).to_string();
        let session_text = ws_text
            .replace("\"a.bin\"", &quoted(&a))
            .replace("\"b.bin\"", &quoted(&b));
        let session = last_session_path(&cfg_dir);
        std::fs::write(&session, &session_text).unwrap();
        let restored = boot(LaunchConfig {
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        assert!(restored.doc.path().is_none(), "demo buffer instead");
        let (status, kept) = restored
            .status_message
            .split_once(" | Last session kept as ")
            .unwrap_or_else(|| panic!("{}", restored.status_message));
        assert_eq!(status, refused(&session, 2));
        assert!(!session.exists());
        assert_eq!(std::fs::read_to_string(kept).unwrap(), session_text);
    }

    #[test]
    fn workspaces_are_measured_as_nybble_would_save_them() {
        use crate::config::{Bookmark, MAX_WORKSPACE_FILE_BYTES, WorkspaceFile, WorkspaceTab};
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        let a = bundle.join("a.bin");
        std::fs::write(&a, [1u8; 64]).unwrap();
        let ws_path = bundle.join("w.nybble-workspace.toml");
        // As Nybble saves a workspace listing a.bin with one bookmark: with an absolute path, and
        // every field.
        let as_saved = |label: String| {
            toml::to_string_pretty(&WorkspaceFile {
                version: 1,
                active_tab: 0,
                tabs: vec![WorkspaceTab {
                    path: a.clone(),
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
            })
            .unwrap()
        };
        let room = MAX_WORKSPACE_FILE_BYTES as usize - as_saved(String::new()).len();
        // The same, but for a path relative to the workspace's folder, as one written by hand may
        // give: the file is smaller than what Nybble writes for it.
        let write = |label: &str| {
            let saved = as_saved(label.to_owned());
            let raw: String = saved
                .lines()
                .map(|line| {
                    if line.starts_with("path = ") {
                        "path = \"a.bin\"\n".to_owned()
                    } else {
                        format!("{line}\n")
                    }
                })
                .collect();
            assert!(raw.len() < saved.len() && raw.len() < MAX_WORKSPACE_FILE_BYTES as usize);
            std::fs::write(&ws_path, &raw).unwrap();
        };
        let boot = || {
            NybbleApp::boot(LaunchConfig {
                bytes_per_row: Some(16),
                ..LaunchConfig::default()
            })
            .0
        };

        // At the limit once saved: opened, and saved over itself.
        write(&"x".repeat(room));
        let mut app = boot();
        let _ = app.update(Message::OpenWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(
            app.status_message,
            format!("Opened workspace {} (1 tab(s))", ws_path.display())
        );
        let _ = app.update(Message::SaveWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(
            app.status_message,
            format!("Saved workspace to {}", ws_path.display())
        );
        let written = std::fs::read_to_string(&ws_path).unwrap();
        assert!(
            written == as_saved("x".repeat(room)),
            "{} bytes written",
            written.len()
        );

        // One byte more: not opened, though the file itself is within the limit.
        write(&"x".repeat(room + 1));
        let mut app = boot();
        let _ = app.update(Message::OpenWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(
            app.status_message,
            format!(
                "Workspace {} not opened: as Nybble would save it, it would be larger than 2 MiB, \
                 the most a workspace file may have (1 tab(s), 1 bookmark(s))",
                ws_path.display()
            )
        );
        assert!(app.doc.path().is_none());
    }

    #[test]
    fn the_last_session_note_is_shown_once_while_the_session_cannot_be_saved() {
        let dir = tempdir().unwrap();
        let files: Vec<std::path::PathBuf> = ["a.bin", "b.bin", "c.bin"]
            .iter()
            .map(|name| {
                let file = dir.path().join(name);
                std::fs::write(&file, [7u8; 32]).unwrap();
                file
            })
            .collect();
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), "restore_last_session = true\n").unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: files.clone(),
            config_dir: Some(cfg_dir.clone()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        app.persist_last_session();
        let session = crate::config::last_session_path(&cfg_dir);
        let session_before = std::fs::read_to_string(&session).unwrap();
        let note = "Last session not saved: it would be larger than 2 MiB";
        let notes = |app: &NybbleApp| app.status_text().matches(note).count();

        // A label longer than a workspace file may be, such as pasted text, on the first tab.
        let label = "x".repeat(crate::config::MAX_WORKSPACE_FILE_BYTES as usize);
        let _ = app.update(Message::BookmarkInputChanged(label));
        let _ = app.update(Message::AddBookmark);

        // Each tab keeps its own status message: switching to and closing tabs shows the note
        // once, whichever tab is active and however often it is visited.
        for step in [
            Message::SwitchTab(1),
            Message::SwitchTab(2),
            Message::SwitchTab(0),
            Message::SwitchTab(2),
            Message::SwitchTab(0),
            Message::RequestCloseTab(1),
            Message::SwitchTab(1),
            Message::RequestCloseTab(1),
        ] {
            let _ = app.update(step);
            let shown = app.status_text();
            assert_eq!(
                notes(&app),
                1,
                "{}",
                super::truncate_chars_from_left(&shown, 600)
            );
            assert!(!app.status_message.contains(note));
        }
        assert_eq!(app.tab_count(), 1);
        assert_eq!(std::fs::read_to_string(&session).unwrap(), session_before);

        // Once the session can be written again, the note goes.
        let _ = app.update(Message::RemoveBookmark(0));
        let _ = app.update(Message::NewTabDialogPicked(Some(files[1].clone())));
        assert_eq!(notes(&app), 0, "{}", app.status_text());
        assert_ne!(std::fs::read_to_string(&session).unwrap(), session_before);
    }

    #[test]
    fn workspace_bookmark_and_file_size_caps_are_reported() {
        use crate::config::{MAX_WORKSPACE_BOOKMARKS, MAX_WORKSPACE_FILE_BYTES};
        let dir = tempdir().unwrap();
        let file = dir.path().join("t.bin");
        std::fs::write(&file, [0u8; 64]).unwrap();
        let mut tab = workspace_tab(&file);
        tab.read_only = true;
        tab.bookmarks = (0..MAX_WORKSPACE_BOOKMARKS as u64 + 2)
            .map(|offset| super::Bookmark {
                offset,
                length: 1,
                label: String::new(),
                color: crate::hex_grid::BookmarkColor::default(),
            })
            .collect();
        let ws_path = dir.path().join("marks.nybble-workspace.toml");
        save_workspace(&ws_path, vec![tab]);

        let (app, _) = NybbleApp::boot(LaunchConfig {
            workspace: Some(ws_path),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.bookmarks.len(), MAX_WORKSPACE_BOOKMARKS);
        assert!(
            app.status_message
                .contains("(1 tab(s); 2 bookmark(s) not loaded: a workspace keeps at most 10000)"),
            "{}",
            app.status_message
        );

        // The last-session file is not read past the size limit either, but it is kept aside
        // rather than deleted, with the copies kept earlier pruned to the newest five.
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), "restore_last_session = true\n").unwrap();
        let session = crate::config::last_session_path(&cfg_dir);
        let earlier: Vec<std::path::PathBuf> = (1..=5)
            .map(|secs| cfg_dir.join(format!("last-session.nybble-workspace.toml.invalid-{secs}")))
            .collect();
        for copy in &earlier {
            std::fs::write(copy, "old\n").unwrap();
        }
        std::fs::File::create(&session)
            .unwrap()
            .set_len(MAX_WORKSPACE_FILE_BYTES + 1)
            .unwrap();
        let (restored, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir.clone()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert!(restored.doc.path().is_none(), "demo buffer instead");
        assert!(
            restored.status_message.contains("failed to read workspace")
                && restored.status_message.contains("larger than 2 MiB"),
            "{}",
            restored.status_message
        );
        let kept = restored
            .status_message
            .split_once(" | Last session kept as ")
            .map(|(_, copy)| std::path::PathBuf::from(copy))
            .unwrap_or_else(|| panic!("{}", restored.status_message));
        assert!(!session.exists());
        assert_eq!(
            std::fs::metadata(&kept).unwrap().len(),
            MAX_WORKSPACE_FILE_BYTES + 1
        );
        assert!(!earlier[0].exists(), "the oldest copy makes room");
        assert!(earlier[1..].iter().all(|copy| copy.exists()));
    }

    #[test]
    fn open_workspace_refuses_unloadable_files_before_the_save_prompt() {
        let dir = tempdir().unwrap();
        let a = dir.path().join("a.bin");
        let b = dir.path().join("b.bin");
        std::fs::write(&a, [1u8; 32]).unwrap();
        std::fs::write(&b, [2u8; 32]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![a.clone(), b.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        app.doc.write_byte(0, 0x55, EditMode::Overwrite).unwrap();
        let unchanged = |app: &NybbleApp, status: &str| {
            app.pending_confirm.is_none()
                && app.tab_count() == 2
                && app.doc.is_dirty()
                && app.status_message.starts_with(status)
        };

        // A directory, and a file larger than a workspace may be: no prompt, nothing closed.
        let _ = app.update(Message::OpenWorkspacePicked(Some(dir.path().to_path_buf())));
        assert!(
            unchanged(&app, "failed to read workspace"),
            "{}",
            app.status_message
        );
        assert!(app.status_message.contains("a directory"));
        let big = dir.path().join("big.nybble-workspace.toml");
        std::fs::File::create(&big)
            .unwrap()
            .set_len(crate::config::MAX_WORKSPACE_FILE_BYTES + 1)
            .unwrap();
        let _ = app.update(Message::OpenWorkspacePicked(Some(big)));
        assert!(
            unchanged(&app, "failed to read workspace"),
            "{}",
            app.status_message
        );
        assert!(app.status_message.contains("larger than 2 MiB"));

        // Nor for one that does not parse, or none of whose files can be read.
        let invalid = dir.path().join("invalid.nybble-workspace.toml");
        std::fs::write(&invalid, "[[tabs]\npath = 'b.bin'\n").unwrap();
        let _ = app.update(Message::OpenWorkspacePicked(Some(invalid)));
        assert!(
            unchanged(&app, "invalid workspace"),
            "{}",
            app.status_message
        );
        let unreadable = dir.path().join("unreadable.nybble-workspace.toml");
        save_workspace(
            &unreadable,
            vec![
                workspace_tab(&dir.path().join("missing.bin")),
                workspace_tab(dir.path()),
            ],
        );
        let _ = app.update(Message::OpenWorkspacePicked(Some(unreadable.clone())));
        assert!(
            unchanged(
                &app,
                &format!(
                    "Workspace {} has no readable files (2 skipped, first: {}: ",
                    unreadable.display(),
                    dir.path().join("missing.bin").display()
                )
            ),
            "{}",
            app.status_message
        );
        save_workspace(&unreadable, Vec::new());
        let _ = app.update(Message::OpenWorkspacePicked(Some(unreadable.clone())));
        assert!(
            unchanged(
                &app,
                &format!(
                    "Workspace {} has no readable files (it lists no tabs)",
                    unreadable.display()
                )
            ),
            "{}",
            app.status_message
        );

        // A workspace that stops being loadable while the prompt is open: Discard closes nothing.
        let ws_path = dir.path().join("w.nybble-workspace.toml");
        let c = dir.path().join("c.bin");
        let breakers: [(&str, &dyn Fn()); 3] = [
            ("failed to read workspace", &|| {
                std::fs::remove_file(&ws_path).unwrap();
                std::fs::create_dir(&ws_path).unwrap();
            }),
            ("invalid workspace", &|| {
                std::fs::write(&ws_path, "tabs = 1\n").unwrap();
            }),
            ("Workspace ", &|| std::fs::remove_file(&c).unwrap()),
        ];
        for (status, break_it) in breakers {
            if ws_path.is_dir() {
                std::fs::remove_dir(&ws_path).unwrap();
            }
            std::fs::write(&c, [3u8; 32]).unwrap();
            save_workspace(&ws_path, vec![workspace_tab(&c)]);
            let _ = app.update(Message::OpenWorkspacePicked(Some(ws_path.clone())));
            assert!(matches!(
                app.pending_confirm,
                Some(super::PendingAction::OpenWorkspacePath(_))
            ));
            break_it();
            let _ = app.update(Message::ConfirmDiscardAndContinue);
            assert!(unchanged(&app, status), "{}", app.status_message);
        }
    }

    #[test]
    fn saving_over_a_workspace_says_which_tabs_it_drops() {
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        let count = super::MAX_WORKSPACE_TABS + 2;
        let mut raw = String::new();
        for i in 0..count {
            std::fs::write(bundle.join(format!("f{i}.bin")), [i as u8; 16]).unwrap();
            raw.push_str(&format!(
                "[[tabs]]\npath = \"f{i}.bin\"\nread_only = true\n"
            ));
        }
        let ws_path = bundle.join("big.nybble-workspace.toml");
        std::fs::write(&ws_path, raw).unwrap();
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), "restore_last_session = true\n").unwrap();
        let boot = |workspace: Option<std::path::PathBuf>| {
            NybbleApp::boot(LaunchConfig {
                workspace,
                config_dir: Some(cfg_dir.clone()),
                bytes_per_row: Some(16),
                ..LaunchConfig::default()
            })
            .0
        };
        let listed = || {
            crate::config::WorkspaceFile::load_from_path(&ws_path)
                .unwrap()
                .tabs
                .len()
        };

        // The next run restores the tabs that were open, not the ones the workspace kept aside.
        let first_run = boot(Some(ws_path.clone()));
        assert_eq!(first_run.tab_count(), super::MAX_WORKSPACE_TABS);
        drop(first_run);
        let mut app = boot(None);
        assert_eq!(app.tab_count(), super::MAX_WORKSPACE_TABS);
        let f64 = bundle.join("f64.bin");
        let _ = app.update(Message::SaveWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(listed(), super::MAX_WORKSPACE_TABS);
        assert_eq!(
            app.status_message,
            format!(
                "Saved workspace to {} (dropped the 2 tab(s) it listed that are not open, first: \
                 {})",
                ws_path.display(),
                f64.display()
            )
        );
        // Nothing more to say the next time, nor for a new file or one that is no workspace.
        let _ = app.update(Message::SaveWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(
            app.status_message,
            format!("Saved workspace to {}", ws_path.display())
        );
        let other = dir.path().join("other.toml");
        std::fs::write(&other, "not = [a workspace\n").unwrap();
        let _ = app.update(Message::SaveWorkspacePicked(Some(other.clone())));
        assert_eq!(
            app.status_message,
            format!("Saved workspace to {}", other.display())
        );
    }

    #[test]
    fn saving_over_a_workspace_counts_every_tab_it_drops() {
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        let a = bundle.join("a.bin");
        std::fs::write(&a, [1u8; 16]).unwrap();
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![a.clone()],
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let target = bundle.join("other.nybble-workspace.toml");
        let saved = format!("Saved workspace to {}", target.display());
        let mut save_over = |entries: String| {
            std::fs::write(&target, format!("tabs = [\n{entries}]\n")).unwrap();
            let _ = app.update(Message::SaveWorkspacePicked(Some(target.clone())));
            let status = app.status_message.strip_prefix(&saved);
            status
                .unwrap_or_else(|| panic!("{}", app.status_message))
                .to_owned()
        };

        // Far more tabs than a load of it brings, none of them open: all are counted.
        let many: String = (0..5_000)
            .map(|i| format!("{{path=\"u{i}.bin\"}},\n"))
            .collect();
        assert_eq!(
            save_over(many),
            format!(
                " (dropped the 5000 tab(s) it listed that are not open, first: {})",
                bundle.join("u0.bin").display()
            )
        );

        // Tabs with the name of an open file are resolved on disk to tell, but only so many:
        // beyond that they are left out, and the count is a lower bound.
        let named: String = (0..1_100)
            .map(|i| format!("{{path=\"d{i}/a.bin\"}},\n"))
            .collect();
        assert_eq!(
            save_over(format!("{{path=\"a.bin\"}},\n{named}")),
            format!(
                " (dropped at least 1063 tab(s) it listed that are not open, first: {})",
                super::absolute_path(&bundle.join("d0/a.bin")).display()
            )
        );

        // Every tab it resolved on disk is open, but those beyond that may not be: it says how
        // many were left out.
        let lookups = super::MAX_WORKSPACE_TABS + super::MAX_UNOPENED_WORKSPACE_TABS;
        assert_eq!(
            save_over("{path=\"./a.bin\"},\n".repeat(lookups + 36)),
            " (may have dropped tab(s) it listed: 36 with the name of an open file were not \
             checked)"
        );

        // Saved over the workspace it loaded, none of the tabs it kept unopened being left: here
        // each names a file open in a tab.
        let mut raw = String::from("tabs = [\n");
        for i in 0..super::MAX_WORKSPACE_TABS {
            std::fs::write(bundle.join(format!("f{i}.bin")), [i as u8; 16]).unwrap();
            raw.push_str(&format!("{{path=\"f{i}.bin\",read_only=true}},\n"));
        }
        for i in 0..super::MAX_UNOPENED_WORKSPACE_TABS {
            let open = i % super::MAX_WORKSPACE_TABS;
            raw.push_str(&format!("{{path=\"./f{open}.bin\"}},\n"));
        }
        for i in 0..10 {
            raw.push_str(&format!("{{path=\"u{i}.bin\"}},\n"));
        }
        raw.push_str("]\n");
        let ws_path = bundle.join("big.nybble-workspace.toml");
        std::fs::write(&ws_path, raw).unwrap();
        let _ = app.update(Message::OpenWorkspacePicked(Some(ws_path.clone())));
        assert!(
            app.status_message.ends_with(
                "(64 tab(s); 1010 more not opened: a workspace opens at most 64 tabs, and saving \
                 over it keeps 1000 of them)"
            ),
            "{}",
            app.status_message
        );
        let _ = app.update(Message::SaveWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(
            app.status_message,
            format!(
                "Saved workspace to {} (dropped the 10 tab(s) it listed that were not opened, \
                 beyond the first 1000)",
                ws_path.display()
            )
        );
        let listed = crate::config::WorkspaceFile::load_from_path(&ws_path).unwrap();
        assert_eq!(listed.tabs.len(), super::MAX_WORKSPACE_TABS);
    }

    #[test]
    fn open_files_match_workspace_entries_by_file_identity() {
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        let f1 = bundle.join("f1.bin");
        std::fs::write(&f1, [1u8; 4]).unwrap();
        std::fs::write(bundle.join("f2.bin"), [2u8; 4]).unwrap();
        let open = super::OpenFiles::new([f1.as_path()]);
        assert!(open.contains(&f1));
        assert!(open.contains(&bundle.join("..").join("bundle").join("f1.bin")));
        assert!(!open.contains(&bundle.join("f2.bin")));
        assert!(
            !open.contains(&dir.path().join("f1.bin")),
            "same name, another file"
        );
        #[cfg(unix)]
        {
            // Opened through a symlink: entries naming the file itself match too. An entry that
            // is a differently named link to an open file is not resolved, so it is kept.
            let link = dir.path().join("link.bin");
            std::os::unix::fs::symlink(&f1, &link).unwrap();
            let through_link = super::OpenFiles::new([link.as_path()]);
            assert!(through_link.contains(&f1));
            assert!(through_link.contains(&link));
            assert!(!open.contains(&link));
        }
    }

    #[test]
    fn saving_over_a_capped_workspace_lists_each_file_once() {
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        let count = super::MAX_WORKSPACE_TABS + 3;
        let mut raw = String::new();
        for i in 0..count {
            std::fs::write(bundle.join(format!("f{i}.bin")), [i as u8; 16]).unwrap();
            raw.push_str(&format!(
                "[[tabs]]\npath = \"f{i}.bin\"\nread_only = true\n"
            ));
        }
        // Listed again past the tabs it opens, under another spelling.
        raw.push_str("[[tabs]]\npath = \"./f1.bin\"\nread_only = true\n");
        let ws_path = bundle.join("big.nybble-workspace.toml");
        std::fs::write(&ws_path, raw).unwrap();
        // The files a workspace lists, sorted, each as its canonical path.
        let listed = || {
            let ws = crate::config::WorkspaceFile::load_from_path(&ws_path).unwrap();
            let mut files: Vec<_> = ws
                .tabs
                .iter()
                .map(|t| std::fs::canonicalize(&t.path).unwrap())
                .collect();
            files.sort();
            files
        };
        let files = |skip: &[usize]| {
            let mut files: Vec<_> = (0..count)
                .filter(|i| !skip.contains(i))
                .map(|i| std::fs::canonicalize(bundle.join(format!("f{i}.bin"))).unwrap())
                .collect();
            files.sort();
            files
        };

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            workspace: Some(ws_path.clone()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.tab_count(), super::MAX_WORKSPACE_TABS);
        assert!(app.status_message.contains("4 more not opened"));

        // Once opened, a file it did not open is a tab like any other: closed again, it leaves
        // the workspace.
        let _ = app.update(Message::NewTabDialogPicked(Some(bundle.join("f66.bin"))));
        let _ = app.update(Message::RequestCloseTab(app.active_tab_index()));
        assert_eq!(app.tab_count(), super::MAX_WORKSPACE_TABS);

        // Opened under yet another spelling and still open, it is listed once.
        let f65 = bundle.join("..").join("bundle").join("f65.bin");
        let _ = app.update(Message::NewTabDialogPicked(Some(f65)));
        assert_eq!(app.tab_count(), super::MAX_WORKSPACE_TABS + 1);
        let _ = app.update(Message::SaveWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(listed(), files(&[66]));
        assert!(
            app.status_message
                .ends_with("(kept the 1 tab(s) it lists that were not opened)"),
            "{}",
            app.status_message
        );

        let _ = app.update(Message::RequestCloseTab(app.active_tab_index()));
        assert_eq!(app.tab_count(), super::MAX_WORKSPACE_TABS);
        let _ = app.update(Message::SaveWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(listed(), files(&[65, 66]));
    }

    #[test]
    fn saving_over_a_capped_workspace_keeps_the_tabs_it_did_not_open() {
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        let count = super::MAX_WORKSPACE_TABS + 3;
        // Hand-written, with entries relative to the workspace file.
        let mut raw = String::new();
        for i in 0..count {
            std::fs::write(bundle.join(format!("f{i}.bin")), [i as u8; 16]).unwrap();
            raw.push_str(&format!(
                "[[tabs]]\npath = \"f{i}.bin\"\nread_only = true\n"
            ));
        }
        let ws_path = bundle.join("big.nybble-workspace.toml");
        std::fs::write(&ws_path, raw).unwrap();
        let listed = |path: &std::path::Path| {
            let ws = crate::config::WorkspaceFile::load_from_path(path).unwrap();
            ws.tabs.into_iter().map(|t| t.path).collect::<Vec<_>>()
        };
        let all: Vec<_> = (0..count)
            .map(|i| bundle.join(format!("f{i}.bin")))
            .collect();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let _ = app.update(Message::OpenWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(app.tab_count(), super::MAX_WORKSPACE_TABS);
        assert!(app.status_message.contains("3 more not opened"));

        // Another workspace file gets the open tabs only.
        let other = dir.path().join("other.nybble-workspace.toml");
        let _ = app.update(Message::SaveWorkspacePicked(Some(other.clone())));
        assert_eq!(listed(&other), all[..super::MAX_WORKSPACE_TABS]);
        assert!(
            !app.status_message.contains("kept"),
            "{}",
            app.status_message
        );

        // The same file, here reached through other spellings of its path, keeps all of them.
        let dotdot = bundle
            .join("..")
            .join("bundle")
            .join("big.nybble-workspace.toml");
        #[cfg(unix)]
        let spellings = {
            let link = dir.path().join("link");
            std::os::unix::fs::symlink(&bundle, &link).unwrap();
            [dotdot, link.join("big.nybble-workspace.toml")]
        };
        #[cfg(not(unix))]
        let spellings = [dotdot];
        for same in spellings {
            std::fs::write(&ws_path, "").unwrap();
            let _ = app.update(Message::SaveWorkspacePicked(Some(same.clone())));
            assert_eq!(listed(&ws_path), all, "{}", same.display());
            assert!(
                app.status_message
                    .ends_with("(kept the 3 tab(s) it lists that were not opened)"),
                "{}",
                app.status_message
            );
        }

        // Reopened, it is capped the same way, and saving it again changes nothing.
        let (mut reopened, _) = NybbleApp::boot(LaunchConfig {
            workspace: Some(ws_path.clone()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(reopened.tab_count(), super::MAX_WORKSPACE_TABS);
        let _ = reopened.update(Message::SaveWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(listed(&ws_path), all);
    }

    #[test]
    fn a_file_a_workspace_did_not_open_keeps_its_entry_when_opened() {
        use crate::config::{
            Bookmark, WorkspaceFile, WorkspaceTab, load_file_bookmarks, save_file_bookmarks,
        };
        let bookmark = |offset: u64, label: &str| Bookmark {
            offset,
            length: 1,
            label: label.to_owned(),
            color: crate::hex_grid::BookmarkColor::default(),
        };
        let labels = |bookmarks: &[Bookmark]| {
            bookmarks
                .iter()
                .map(|b| (b.offset, b.label.clone()))
                .collect::<Vec<_>>()
        };
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        let count = super::MAX_WORKSPACE_TABS + 2;
        // The entries past the tabs it opens hold a position and a note from whoever wrote it.
        let mut raw = String::new();
        for i in 0..count {
            std::fs::write(bundle.join(format!("f{i}.bin")), [i as u8; 64]).unwrap();
            raw.push_str(&format!(
                "[[tabs]]\npath = \"f{i}.bin\"\nread_only = true\n"
            ));
            if i >= super::MAX_WORKSPACE_TABS {
                raw.push_str(
                    "cursor = 40\n[[tabs.bookmarks]]\noffset = 3\nlabel = \"colleague's note\"\n",
                );
            }
        }
        let ws_path = bundle.join("big.nybble-workspace.toml");
        std::fs::write(&ws_path, raw).unwrap();
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let f64_path = bundle.join(format!("f{}.bin", super::MAX_WORKSPACE_TABS));
        let f65_path = bundle.join(format!("f{}.bin", super::MAX_WORKSPACE_TABS + 1));
        let entries_for = |file: &std::path::Path| -> Vec<WorkspaceTab> {
            let file = std::fs::canonicalize(file).unwrap();
            WorkspaceFile::load_from_path(&ws_path)
                .unwrap()
                .tabs
                .into_iter()
                .filter(|t| std::fs::canonicalize(&t.path).is_ok_and(|p| p == file))
                .collect()
        };

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            workspace: Some(ws_path.clone()),
            config_dir: Some(cfg_dir.clone()),
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        assert_eq!(app.tab_count(), super::MAX_WORKSPACE_TABS);

        // Opened in a new tab, a file with no stored bookmarks shows the entry's, at its position,
        // without writing them to the bookmark store.
        let _ = app.update(Message::NewTabDialogPicked(Some(f64_path.clone())));
        assert_eq!(labels(&app.bookmarks), [(3, "colleague's note".to_owned())]);
        assert_eq!(app.cursor, 40);
        assert!(load_file_bookmarks(&cfg_dir, &f64_path).value.is_empty());

        // Bookmarks stored for the file win, as when a workspace opens it; the position is the
        // entry's all the same. Here it is opened in the active tab.
        save_file_bookmarks(&cfg_dir, &f65_path, &[bookmark(7, "mine")]).unwrap();
        let _ = app.update(Message::NewFile);
        let _ = app.update(Message::OpenDialogPicked(Some(f65_path.clone())));
        assert_eq!(app.doc.path(), Some(f65_path.as_path()));
        assert_eq!(labels(&app.bookmarks), [(7, "mine".to_owned())]);
        assert_eq!(app.cursor, 40);

        // Saved over, the workspace lists each of them once, for its tab, with what it held.
        let _ = app.update(Message::SaveWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(
            app.status_message,
            format!("Saved workspace to {}", ws_path.display())
        );
        assert_eq!(
            WorkspaceFile::load_from_path(&ws_path).unwrap().tabs.len(),
            count
        );
        let [f64_entry] = &entries_for(&f64_path)[..] else {
            panic!("{:?}", entries_for(&f64_path));
        };
        assert_eq!(
            labels(&f64_entry.bookmarks),
            [(3, "colleague's note".to_owned())]
        );
        assert_eq!(f64_entry.cursor, 40);
        let [f65_entry] = &entries_for(&f65_path)[..] else {
            panic!("{:?}", entries_for(&f65_path));
        };
        assert_eq!(labels(&f65_entry.bookmarks), [(7, "mine".to_owned())]);
        assert_eq!(f65_entry.cursor, 40);
    }

    #[test]
    fn only_bookmarks_taken_from_a_workspace_count_against_its_budget() {
        use crate::config::{
            Bookmark, MAX_WORKSPACE_BOOKMARKS, last_session_path, save_file_bookmarks,
        };
        let dir = tempdir().unwrap();
        for name in ["a.bin", "b.bin", "c.bin"] {
            std::fs::write(dir.path().join(name), vec![0u8; 1 << 16]).unwrap();
        }
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        std::fs::write(cfg_dir.join("config.toml"), "restore_last_session = true\n").unwrap();
        // The user's own bookmarks of a.bin, as many as a workspace brings, in its store.
        let stored: Vec<Bookmark> = (0..MAX_WORKSPACE_BOOKMARKS as u64)
            .map(|offset| Bookmark {
                offset,
                length: 1,
                label: String::new(),
                color: crate::hex_grid::BookmarkColor::default(),
            })
            .collect();
        save_file_bookmarks(&cfg_dir, &dir.path().join("a.bin"), &stored).unwrap();
        let write_workspace = |name: &str, tabs: &[(&str, usize)]| {
            let mut raw = String::new();
            for (file, count) in tabs {
                raw.push_str(&format!(
                    "[[tabs]]\npath = \"{file}\"\nread_only = true\nbookmarks = ["
                ));
                for offset in 0..*count {
                    raw.push_str(&format!("{{offset = {offset}, label = \"note\"}},"));
                }
                raw.push_str("]\n");
            }
            let path = dir.path().join(name);
            std::fs::write(&path, raw).unwrap();
            path
        };
        let per_tab = |app: &NybbleApp| {
            app.build_workspace_file()
                .tabs
                .iter()
                .map(|tab| tab.bookmarks.len())
                .collect::<Vec<_>>()
        };
        let boot = |workspace: Option<std::path::PathBuf>| {
            NybbleApp::boot(LaunchConfig {
                workspace,
                config_dir: Some(cfg_dir.clone()),
                bytes_per_row: Some(16),
                ..LaunchConfig::default()
            })
            .0
        };

        // Neither the bookmarks shown instead of a tab's own (those stored for a.bin) nor those
        // of a tab that is not opened count.
        let ws_path = write_workspace(
            "w.nybble-workspace.toml",
            &[
                ("a.bin", MAX_WORKSPACE_BOOKMARKS),
                ("missing.bin", MAX_WORKSPACE_BOOKMARKS),
                ("b.bin", 50),
            ],
        );
        let app = boot(Some(ws_path));
        assert_eq!(per_tab(&app), [MAX_WORKSPACE_BOOKMARKS, 50]);
        assert!(
            !app.status_message.contains("not loaded"),
            "{}",
            app.status_message
        );
        drop(app);
        // Restored from the last session, again and again, it keeps them all.
        for _ in 0..2 {
            let app = boot(None);
            let session = last_session_path(&cfg_dir);
            assert!(
                app.status_message.starts_with(&format!(
                    "Opened workspace {} (2 tab(s))",
                    session.display()
                )),
                "{}",
                app.status_message
            );
            assert_eq!(per_tab(&app), [MAX_WORKSPACE_BOOKMARKS, 50]);
        }

        // Those it does bring still count, whichever tabs they are in.
        let ws_path = write_workspace(
            "more.nybble-workspace.toml",
            &[
                ("a.bin", 5),
                ("b.bin", MAX_WORKSPACE_BOOKMARKS + 5),
                ("c.bin", 5),
            ],
        );
        let mut app = boot(None);
        let _ = app.update(Message::OpenWorkspacePicked(Some(ws_path)));
        assert_eq!(
            per_tab(&app),
            [MAX_WORKSPACE_BOOKMARKS, MAX_WORKSPACE_BOOKMARKS, 0]
        );
        assert!(
            app.status_message.ends_with(
                "(3 tab(s); 10 bookmark(s) not loaded: a workspace keeps at most 10000)"
            ),
            "{}",
            app.status_message
        );
    }

    #[test]
    fn tabs_a_workspace_keeps_unopened_take_bookmarks_after_the_opened_ones() {
        use super::MAX_WORKSPACE_TABS;
        use crate::config::{MAX_WORKSPACE_BOOKMARKS, WorkspaceFile};
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        for i in 0..MAX_WORKSPACE_TABS {
            std::fs::write(bundle.join(format!("f{i}.bin")), vec![i as u8; 1 << 14]).unwrap();
        }
        let bookmarks = |count: u64| -> String {
            (0..count)
                .rev()
                .map(|offset| format!("{{offset={offset},label=\"\"}},"))
                .collect()
        };
        // Tabs to open, the first with `first` bookmarks, then two more tabs (whose files need not
        // exist) with 6,000 bookmarks each.
        let write_workspace = |name: &str, first: u64| {
            let mut raw = String::from("tabs = [\n");
            for i in 0..MAX_WORKSPACE_TABS {
                let marks = bookmarks(if i == 0 { first } else { 0 });
                raw.push_str(&format!(
                    "{{path=\"f{i}.bin\",read_only=true,bookmarks=[{marks}]}},\n"
                ));
            }
            for i in 0..2 {
                let marks = bookmarks(6_000);
                raw.push_str(&format!("{{path=\"u{i}.bin\",bookmarks=[{marks}]}},\n"));
            }
            raw.push_str("]\n");
            let path = bundle.join(name);
            std::fs::write(&path, raw).unwrap();
            path
        };
        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        // Opens the workspace, checks the note on its bookmarks, saves over it, and returns how
        // many bookmarks each tab it wrote has.
        let mut open_and_save = |path: &std::path::Path, dropped: usize| {
            let _ = app.update(Message::OpenWorkspacePicked(Some(path.to_path_buf())));
            assert_eq!(app.tab_count(), MAX_WORKSPACE_TABS);
            assert!(
                app.status_message.ends_with(&format!(
                    "(64 tab(s); 2 more not opened: a workspace opens at most 64 tabs; {dropped} \
                     bookmark(s) not loaded: a workspace keeps at most 10000)"
                )),
                "{}",
                app.status_message
            );
            let _ = app.update(Message::SaveWorkspacePicked(Some(path.to_path_buf())));
            assert!(
                app.status_message
                    .ends_with("(kept the 2 tab(s) it lists that were not opened)"),
                "{}",
                app.status_message
            );
            let saved = WorkspaceFile::load_from_path(path).unwrap();
            assert_eq!(saved.tabs.len(), MAX_WORKSPACE_TABS + 2);
            saved
        };
        let per_tab = |saved: &WorkspaceFile| -> Vec<usize> {
            saved.tabs.iter().map(|tab| tab.bookmarks.len()).collect()
        };

        // The first of the tabs kept unopened keeps all of its own, the second those of the 10,000
        // a workspace keeps that are left: those with the lowest offsets.
        let saved = open_and_save(&write_workspace("carried.nybble-workspace.toml", 0), 2_000);
        let counts = per_tab(&saved);
        assert!(counts[..MAX_WORKSPACE_TABS].iter().all(|&n| n == 0));
        assert_eq!(counts[MAX_WORKSPACE_TABS..], [6_000, 4_000]);
        let last = |tab: &crate::config::WorkspaceTab| tab.bookmarks.last().unwrap().offset;
        assert_eq!(last(&saved.tabs[MAX_WORKSPACE_TABS]), 5_999);
        assert_eq!(last(&saved.tabs[MAX_WORKSPACE_TABS + 1]), 3_999);

        // The tabs it opens take theirs first.
        let saved = open_and_save(
            &write_workspace("first.nybble-workspace.toml", 9_000),
            11_000,
        );
        let counts = per_tab(&saved);
        assert_eq!(counts[0], 9_000);
        assert!(counts[1..MAX_WORKSPACE_TABS].iter().all(|&n| n == 0));
        assert_eq!(counts[MAX_WORKSPACE_TABS..], [1_000, 0]);
        assert_eq!(counts.iter().sum::<usize>(), MAX_WORKSPACE_BOOKMARKS);
    }

    #[test]
    fn a_workspace_at_every_limit_is_saved_back_within_the_size_limit() {
        use super::{MAX_UNOPENED_WORKSPACE_TABS, MAX_WORKSPACE_TABS};
        use crate::config::{MAX_WORKSPACE_BOOKMARKS, MAX_WORKSPACE_FILE_BYTES, WorkspaceFile};
        let dir = tempdir().unwrap();
        let bundle = dir.path().join("bundle");
        std::fs::create_dir(&bundle).unwrap();
        // As compact as TOML allows, so that saving it again writes several times as much: tabs
        // to open with 200 bookmarks each, then more tabs (whose files need not exist).
        let mut raw = String::from("tabs = [\n");
        for i in 0..MAX_WORKSPACE_TABS {
            std::fs::write(bundle.join(format!("f{i}.bin")), [i as u8; 16]).unwrap();
            raw.push_str(&format!("{{path=\"f{i}.bin\",read_only=true,bookmarks=["));
            for offset in 0..200 {
                raw.push_str(&format!("{{offset={offset},label=\"\"}},"));
            }
            raw.push_str("]},\n");
        }
        for i in 0..MAX_UNOPENED_WORKSPACE_TABS + 10 {
            raw.push_str(&format!("{{path=\"u{i}.bin\"}},\n"));
        }
        raw.push_str("]\n");
        let ws_path = bundle.join("big.nybble-workspace.toml");
        std::fs::write(&ws_path, &raw).unwrap();

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            bytes_per_row: Some(16),
            ..LaunchConfig::default()
        });
        let _ = app.update(Message::OpenWorkspacePicked(Some(ws_path.clone())));
        assert_eq!(app.tab_count(), MAX_WORKSPACE_TABS);
        assert!(
            app.status_message.ends_with(
                "(64 tab(s); 1010 more not opened: a workspace opens at most 64 tabs, and saving \
                 over it keeps 1000 of them; 2800 bookmark(s) not loaded: a workspace keeps at \
                 most 10000)"
            ),
            "{}",
            app.status_message
        );

        // Saved over itself, it keeps everything it brought, in a file it can read again.
        let _ = app.update(Message::SaveWorkspacePicked(Some(ws_path.clone())));
        assert!(
            app.status_message.ends_with(
                "(kept the 1000 tab(s) it lists that were not opened; dropped 10 more, beyond \
                 the first 1000)"
            ),
            "{}",
            app.status_message
        );
        let written = std::fs::metadata(&ws_path).unwrap().len();
        assert!(
            written > 2 * raw.len() as u64 && written <= MAX_WORKSPACE_FILE_BYTES,
            "{written} bytes written for {} read",
            raw.len()
        );
        let saved = WorkspaceFile::load_from_path(&ws_path).unwrap();
        let tabs = &saved.tabs;
        assert_eq!(tabs.len(), MAX_WORKSPACE_TABS + MAX_UNOPENED_WORKSPACE_TABS);
        let bookmarks: usize = tabs.iter().map(|tab| tab.bookmarks.len()).sum();
        assert_eq!(bookmarks, MAX_WORKSPACE_BOOKMARKS);

        // Saved again, nothing more is dropped.
        let _ = app.update(Message::SaveWorkspacePicked(Some(ws_path.clone())));
        assert!(
            app.status_message
                .ends_with("(kept the 1000 tab(s) it lists that were not opened)"),
            "{}",
            app.status_message
        );
    }

    #[test]
    fn the_workspace_limits_fit_the_file_size_limit() {
        use super::{MAX_UNOPENED_WORKSPACE_TABS, MAX_WORKSPACE_TABS};
        use crate::config::{MAX_WORKSPACE_BOOKMARKS, MAX_WORKSPACE_FILE_BYTES, WorkspaceFile};
        // The most a workspace other than the last-session file brings, as Nybble writes it with
        // every field set, 20-digit numbers, 200 bytes of paths per tab and 40-byte labels.
        let path = |name: char, len: usize| {
            std::path::PathBuf::from(format!("/{}", name.to_string().repeat(len - 1)))
        };
        let mut tabs: Vec<_> = (0..MAX_WORKSPACE_TABS + MAX_UNOPENED_WORKSPACE_TABS)
            .map(|_| crate::config::WorkspaceTab {
                path: path('p', 120),
                read_only: false,
                cursor: u64::MAX,
                top_row: u64::MAX,
                base_address: u64::MAX,
                format: Some("webassembly".to_owned()),
                schema_path: Some(path('s', 40)),
                diff_path: Some(path('d', 40)),
                bookmarks: Vec::new(),
            })
            .collect();
        for i in 0..MAX_WORKSPACE_BOOKMARKS {
            let tab = i % MAX_WORKSPACE_TABS;
            tabs[tab].bookmarks.push(super::Bookmark {
                // Ascending in each tab, as loading sorts them.
                offset: u64::MAX - (MAX_WORKSPACE_BOOKMARKS - i) as u64,
                length: u64::MAX,
                label: "x".repeat(40),
                color: crate::hex_grid::BookmarkColor::Violet,
            });
        }
        let ws = WorkspaceFile {
            version: 1,
            active_tab: usize::MAX,
            tabs,
        };
        let dir = tempdir().unwrap();
        let ws_path = dir.path().join("limits.nybble-workspace.toml");
        ws.save_to_path(&ws_path).unwrap();
        let written = std::fs::metadata(&ws_path).unwrap().len();
        assert!(written <= MAX_WORKSPACE_FILE_BYTES, "{written} bytes");
        assert_eq!(WorkspaceFile::load_from_path(&ws_path).unwrap(), ws);
    }

    #[test]
    fn malformed_settings_are_reported_in_the_status_bar_and_kept() {
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg");
        std::fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("config.toml");
        let raw = "theme = \"light\"\nbytes_per_row = 32\ndim_null_bytes = 1\n";
        std::fs::write(&cfg_path, raw).unwrap();
        let file = dir.path().join("a.bin");
        std::fs::write(&file, [0u8; 32]).unwrap();
        let kept_copies = || -> Vec<std::path::PathBuf> {
            std::fs::read_dir(&cfg_dir)
                .unwrap()
                .flatten()
                .filter(|e| {
                    e.file_name()
                        .to_string_lossy()
                        .starts_with("config.toml.invalid-")
                })
                .map(|e| e.path())
                .collect()
        };

        let (app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![file.clone()],
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        assert_eq!(app.theme_mode, ThemeMode::Light);
        assert_eq!(app.grid_config.bytes_per_row, 32);
        for part in ["Settings file", "dim_null_bytes", "Original kept as"] {
            assert!(app.status_message.contains(part), "{}", app.status_message);
        }
        // Boot saved the config (recent files) over the broken file; the copy keeps the original.
        let copies = kept_copies();
        assert_eq!(copies.len(), 1);
        assert_eq!(std::fs::read_to_string(&copies[0]).unwrap(), raw);
        let saved = crate::config::AppConfig::load_from_dir(&cfg_dir);
        assert!(saved.warning.is_none());
        assert_eq!(saved.value.theme, ThemeMode::Light);
        assert_eq!(saved.value.recent_files.len(), 1);

        // Loading a workspace at launch does not hide the warning.
        std::fs::write(&cfg_path, raw).unwrap();
        let ws_path = dir.path().join("w.nybble-workspace.toml");
        save_workspace(&ws_path, vec![workspace_tab(&file)]);
        let (ws_app, _) = NybbleApp::boot(LaunchConfig {
            workspace: Some(ws_path),
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });
        assert!(ws_app.status_message.starts_with("Opened workspace"));
        assert!(ws_app.status_message.contains("Settings file"));
        assert_eq!(kept_copies(), copies, "an identical copy is reused");

        // A damaged bookmark store is reported when its file is opened.
        let store = crate::config::bookmark_store_path(&cfg_dir, &file);
        std::fs::create_dir_all(store.parent().unwrap()).unwrap();
        std::fs::write(&store, "[[bookmarks]]\noffset = \"zero\"\nlabel = \"x\"\n").unwrap();
        let mut app = app;
        let _ = app.update(Message::OpenRecentFile(file.clone()));
        assert!(
            app.status_message.contains("Bookmark store")
                && app.status_message.contains("1 of 1 bookmark(s)"),
            "{}",
            app.status_message
        );
        assert!(app.bookmarks.is_empty());
    }

    #[test]
    fn sweep_batches_1_to_3_navigation_session_revert_zoom_and_export() {
        let dir = tempdir().unwrap();
        let cfg_dir = dir.path().join("cfg_sweep");
        let f1 = dir.path().join("a.bin");
        let f2 = dir.path().join("b.bin");
        std::fs::write(&f1, vec![0xAAu8; 128]).unwrap();
        std::fs::write(&f2, vec![0xBBu8; 64]).unwrap();

        // 1. GoTo strict OOB range rejection & `@base + 0x10` single VA
        assert!(super::resolve_goto_target("0x100..0x10", 0, 16, 0).is_err());
        assert!(super::resolve_goto_target("0x100..=0x200", 0, 16, 0).is_err());
        assert_eq!(
            super::resolve_goto_target("@base + 0x10", 0, 256, 0x0800_0000),
            Ok(super::GoToTarget::Offset(0x10))
        );

        let (mut app, _) = NybbleApp::boot(LaunchConfig {
            files: vec![f1.clone(), f2.clone()],
            config_dir: Some(cfg_dir.clone()),
            ..LaunchConfig::default()
        });

        // Empty doc rejects RequestExportHexDump
        let _ = app.update(Message::NewFile);
        let _ = app.update(Message::RequestExportHexDump);
        assert!(app.status_message.contains("empty"));

        // Re-load f1 in active tab and test RevertToSaved past max_undo_steps
        let _ = app.update(Message::NewFile);
        app.doc.set_max_undo_steps(Some(2));
        for _ in 0..5 {
            app.doc.insert(0, &[0xCC]).unwrap();
        }
        assert!(app.doc.is_dirty());
        let _ = app.update(Message::RequestRevertToSaved);
        let _ = app.update(Message::ConfirmDiscardAndContinue);
        assert!(!app.doc.is_dirty());
        assert_eq!(app.doc.len(), 0);

        // Close back to f1, verify Null Pointer rejected under base_address != 0
        app.doc = nybble_core::Document::open(&f1, false).unwrap();
        app.base_address = 0x1000_0000;
        assert!(app.resolve_pointer_target(0).is_err());

        // Jump history: truncate doc so old selection (0x60..=0x70) drops instead of becoming 1B phantom
        app.jump_to(0x60, Some((0x60, 0x70)));
        app.jump_to(0x10, None);
        app.doc = nybble_core::Document::from_bytes(vec![0x11u8; 32], false);
        app.cursor = 0x10;
        let _ = app.update(Message::NavigateBack);
        assert_eq!(app.cursor, 0x1F);
        assert_eq!(app.selection, None);

        // Split Pane top_row preserved on font zoom
        let _ = app.update(Message::ToggleSplitView);
        if let Some(split) = &mut app.split {
            split.top_row = 3;
            split.cursor = 0;
        }
        app.apply_font_size(super::HexFontSize::Large);
        if let Some(split) = &app.split {
            assert_eq!(split.top_row, 1.min(split.top_row)); // clamped to max_top, NOT forced to cursor row 0!
        }

        // SelectRange rejects OOB end and re-seeds stale select_by_end cleanly
        app.cursor = 0x18;
        app.selection = None;
        app.select_by_end = true;
        app.select_len_input = "0x02".to_owned();
        let _ = app.open_bar(super::ActiveBar::SelectRange);
        assert_eq!(app.select_len_input, "0x18");
        app.select_len_input = "0x999".to_owned();
        let _ = app.submit_select_range();
        assert!(app.status_message.contains("exceeds"));

        // restore_last_session with deleted backing files removes stale session file & parses demo buffer
        let _ = app.update(Message::SetRestoreLastSession(true));
        let gone_ws = dir.path().join("gone.bin");
        let sess_path = super::last_session_path(&cfg_dir);
        crate::config::WorkspaceFile {
            version: 1,
            active_tab: 0,
            tabs: vec![crate::config::WorkspaceTab {
                path: gone_ws,
                read_only: false,
                cursor: 0,
                top_row: 0,
                base_address: 0,
                format: None,
                schema_path: None,
                diff_path: None,
                bookmarks: Vec::new(),
            }],
        }
        .save_to_path(&sess_path)
        .unwrap();
        assert!(sess_path.is_file());
        let session_text = std::fs::read_to_string(&sess_path).unwrap();
        let (booted, _) = NybbleApp::boot(LaunchConfig {
            config_dir: Some(cfg_dir),
            ..LaunchConfig::default()
        });
        assert!(!sess_path.exists());
        assert!(!booted.doc.is_empty());
        // Kept aside, so that the session is not lost if its files come back.
        let kept = booted
            .status_message
            .split_once(" | Last session kept as ")
            .unwrap_or_else(|| panic!("{}", booted.status_message))
            .1;
        assert_eq!(std::fs::read_to_string(kept).unwrap(), session_text);
    }

    fn render_app_to_rgba(
        app: &NybbleApp,
        logical_w: f32,
        logical_h: f32,
        scale: f32,
    ) -> (u32, u32, Vec<u8>) {
        use iced::advanced::renderer::Headless as _;
        use std::task::{Context, Poll, Waker};

        let fut = <iced::Renderer as iced::advanced::renderer::Headless>::new(
            iced::Font::DEFAULT,
            iced::Pixels(16.0),
            Some("tiny-skia"),
        );
        let mut pinned = std::pin::pin!(fut);
        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut renderer = match pinned.as_mut().poll(&mut cx) {
            Poll::Ready(Some(r)) => r,
            _ => panic!("tiny-skia headless renderer unavailable"),
        };

        let logical_size = iced::Size::new(logical_w, logical_h);
        let phys_w = (logical_w * scale).round() as u32;
        let phys_h = (logical_h * scale).round() as u32;

        let mut element = app.view();
        let theme = app.theme();
        let palette = theme.palette();

        let mut tree = iced::advanced::widget::Tree::new(&element);
        let limits = iced::advanced::layout::Limits::new(iced::Size::ZERO, logical_size)
            .width(logical_size.width)
            .height(logical_size.height);
        let node = element
            .as_widget_mut()
            .layout(&mut tree, &renderer, &limits);

        element.as_widget().draw(
            &tree,
            &mut renderer,
            &theme,
            &iced::advanced::renderer::Style {
                text_color: palette.text,
            },
            iced::advanced::Layout::new(&node),
            iced::mouse::Cursor::Unavailable,
            &iced::Rectangle::with_size(logical_size),
        );

        let rgba = renderer.screenshot(iced::Size::new(phys_w, phys_h), scale, palette.background);
        assert_eq!(rgba.len(), (phys_w * phys_h * 4) as usize);
        (phys_w, phys_h, rgba)
    }

    #[test]
    #[ignore = "Generates raw RGBA screenshots for README; run via scripts/generate-screenshots.py"]
    fn render_readme_screenshots() {
        use super::{Bookmark, BookmarkColor};
        use std::path::PathBuf;

        let raw_dir = std::env::var_os("NYBBLE_SCREENSHOT_RAW_DIR")
            .map(PathBuf::from)
            .unwrap_or_else(|| std::env::temp_dir().join("nybble-screenshots-raw"));
        std::fs::create_dir_all(&raw_dir).expect("create screenshot output dir");

        let write_scene = |name: &str, app: &NybbleApp| {
            let (w, h, rgba) = render_app_to_rgba(app, 1280.0, 820.0, 2.0);
            let path = raw_dir.join(format!("{name}.rgba"));
            let mut out = Vec::with_capacity(8 + rgba.len());
            out.extend_from_slice(&w.to_le_bytes());
            out.extend_from_slice(&h.to_le_bytes());
            out.extend_from_slice(&rgba);
            std::fs::write(&path, &out).expect("write raw rgba");
            eprintln!("rendered {name}: {w}x{h} ({} B)", out.len());
        };

        let png_bytes = include_bytes!("../../../packaging/icons/nybble-512.png").to_vec();

        let prepare_view = |app: &mut NybbleApp| {
            app.window_size = iced::Size::new(1280.0, 820.0);
            app.apply_scale_factor(2.0);
            app.recompute_grid_layout();
            app.minimap_buckets = nybble_core::compute_minimap_profile(
                &app.doc,
                256,
                256,
                &std::sync::atomic::AtomicBool::new(false),
            )
            .unwrap_or_default();
            app.minimap_pending = false;
            app.refresh_grid();
            app.refresh_right_grid();
        };

        let sync_parse = |app: &mut NybbleApp| {
            let parsed = parse_document_for_state(
                &app.doc,
                app.explicit_format,
                app.explicit_schema.as_deref(),
                &app.schema_registry,
            );
            let _ = app.update(Message::ParsedCompleted(app.parse_gen, parsed));
        };

        // --- Scene 1 & 2: hero-dark & hero-light ---
        let (mut hero, _) = NybbleApp::boot(LaunchConfig {
            config_dir: None,
            ..LaunchConfig::default()
        });
        // Add second tab ("firmware.bin") so tab bar is shown cleanly
        let _ = hero.update(Message::NewFile);
        hero.doc = nybble_core::Document::from_bytes(demo_png_bytes(), false);
        hero.tab_title = Some("firmware_patch.bin".to_owned());
        let _ = hero.update(Message::SwitchTab(0));

        hero.doc = nybble_core::Document::from_bytes(png_bytes.clone(), false);
        hero.tab_title = Some("nybble-512.png".to_owned());
        hero.endianness = nybble_core::Endianness::Big;
        sync_parse(&mut hero);
        let root_ids: Vec<u64> = hero.parsed.roots.iter().map(|n| n.id).collect();
        for nid in root_ids {
            let _ = hero.update(Message::TreeToggleExpand(nid));
        }
        let child_ids: Vec<u64> = hero
            .parsed
            .roots
            .iter()
            .flat_map(|r| r.children.iter().filter(|c| c.has_children).map(|c| c.id))
            .collect();
        for cid in child_ids {
            let _ = hero.update(Message::TreeToggleExpand(cid));
        }
        hero.bookmarks = vec![
            Bookmark {
                offset: 0x00,
                length: 8,
                label: "PNG Signature".to_owned(),
                color: BookmarkColor::Blue,
            },
            Bookmark {
                offset: 0x08,
                length: 25,
                label: "IHDR Header".to_owned(),
                color: BookmarkColor::Amber,
            },
        ];
        hero.cursor = 0x10;
        hero.selection_anchor = None;
        hero.selection = None;
        hero.selection_stats = None;
        prepare_view(&mut hero);
        hero.status_message = "nybble-512.png — PNG (512x512 RGBA, 4 chunks)".to_owned();
        write_scene("hero-dark", &hero);

        let _ = hero.update(Message::SetTheme(ThemeMode::Light));
        prepare_view(&mut hero);
        write_scene("hero-light", &hero);

        // --- Scene 3: diff-hunks ---
        let mut right_bytes = demo_png_bytes();
        // Flip dimensions, text, and IDAT bytes across 4 spaced hunks
        right_bytes[0x12] = 0x07;
        right_bytes[0x13] = 0x80; // width 1920 instead of 1280
        right_bytes[0x2A..0x30].copy_from_slice(b"v0.9.0");
        let idat_pos = right_bytes
            .windows(4)
            .position(|w| w == b"IDAT")
            .unwrap_or(0x70);
        if idat_pos + 18 < right_bytes.len() {
            right_bytes[idat_pos + 6..idat_pos + 14].copy_from_slice(b"PATCHED!");
        }
        let len_r = right_bytes.len();
        right_bytes[len_r - 14..len_r - 12].copy_from_slice(&[0xFA, 0xCE]);

        let (mut diff_app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: None,
            ..LaunchConfig::default()
        });
        let _ = diff_app.update(Message::NewFile);
        diff_app.doc = nybble_core::Document::from_bytes(right_bytes.clone(), true);
        diff_app.tab_title = Some("firmware_v2.bin".to_owned());
        let _ = diff_app.update(Message::SwitchTab(0));

        diff_app.doc = nybble_core::Document::from_bytes(demo_png_bytes(), false);
        diff_app.tab_title = Some("firmware_v1.bin".to_owned());
        sync_parse(&mut diff_app);
        let _ = diff_app.update(Message::DiffWithTab(1));
        if let Some(d) = &mut diff_app.diff {
            d.right_label = "Tab #2: firmware_v2.bin".to_owned();
        }
        let diff_gen = diff_app.diff.as_ref().unwrap().diff_gen;
        let diff_res = nybble_core::diff_sources(
            &diff_app.doc,
            &diff_app.diff.as_ref().unwrap().right_doc,
            nybble_core::DiffOptions::default(),
            &std::sync::atomic::AtomicBool::new(false),
            |_| {},
        )
        .map_err(|e| e.to_string());
        let _ = diff_app.update(Message::DiffCompleted {
            generation: diff_gen,
            result: diff_res,
        });
        let _ = diff_app.update(Message::ToggleDiffHunksDrawer);
        let _ = diff_app.update(Message::DiffJumpHunk(0));
        prepare_view(&mut diff_app);
        write_scene("diff-hunks", &diff_app);

        // --- Scene 4 & 5: command-palette & integrity-checklist ---
        let mut corrupt_png = png_bytes.clone();
        // Flip bit in IHDR height so PNG CRC32 anomaly is triggered cleanly
        corrupt_png[0x17] ^= 0x01;
        let (mut modal_app, _) = NybbleApp::boot(LaunchConfig {
            config_dir: None,
            ..LaunchConfig::default()
        });
        modal_app.doc = nybble_core::Document::from_bytes(corrupt_png, false);
        modal_app.tab_title = Some("firmware_image.png".to_owned());
        sync_parse(&mut modal_app);
        let modal_roots: Vec<u64> = modal_app.parsed.roots.iter().map(|n| n.id).collect();
        for nid in modal_roots.iter().take(2) {
            let _ = modal_app.update(Message::TreeToggleExpand(*nid));
        }
        modal_app.bookmarks = vec![Bookmark {
            offset: 0x08,
            length: 25,
            label: "IHDR Chunk".to_owned(),
            color: BookmarkColor::Amber,
        }];
        modal_app.cursor = 0x17;
        prepare_view(&mut modal_app);
        modal_app.status_message =
            "firmware_image.png — PNG parsed · 1 CRC32 mismatch detected".to_owned();

        let _ = modal_app.update(Message::ToggleCommandPalette);
        let _ = modal_app.update(Message::CommandPaletteQueryChanged(String::new()));
        write_scene("command-palette", &modal_app);

        let _ = modal_app.update(Message::CloseCommandPalette);
        let _ = modal_app.update(Message::RunIntegrityCheck);
        assert!(
            modal_app.integrity_checklist.is_some(),
            "corrupt PNG IHDR should populate integrity checklist"
        );
        write_scene("integrity-checklist", &modal_app);

        // --- Scene 6: settings-memory ---
        let _ = hero.update(Message::SetTheme(ThemeMode::Dark));
        hero.config_dir = Some(PathBuf::from("~/.config/nybble"));
        prepare_view(&mut hero);
        let _ = hero.update(Message::ToggleSettings);
        write_scene("settings-memory", &hero);
    }
}
