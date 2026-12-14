use std::fs::{File, Metadata, OpenOptions};
use std::io::{BufWriter, Read as _, Write};
#[cfg(not(unix))]
use std::io::{Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use tempfile::NamedTempFile;

use crate::paged_file::{DEFAULT_CACHE_PAGES, DEFAULT_PAGE_SIZE, write_file_all_at};
use crate::{
    ByteSource, ByteTransform, CoreError, FillPattern, MAX_TRANSFORM_BYTES, PagedFile, Piece,
    PieceTable, PieceTableSnapshot, SliceSource, apply_transform_in_place, generate_fill_bytes,
};

const STREAM_CHUNK_BYTES: usize = 1024 * 1024;
const INPLACE_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_PAGE_CACHE_BYTES: usize = DEFAULT_CACHE_PAGES * DEFAULT_PAGE_SIZE as usize;

/// Editing behavior when typing bytes or nibbles in the hex grid.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum EditMode {
    /// Replace bytes at the cursor without changing file length.
    #[default]
    Overwrite,
    /// Insert bytes at the cursor, shifting subsequent bytes right.
    Insert,
}

/// Strategy used when saving a modified document.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SaveStrategy {
    /// Automatically choose [`SaveStrategy::InPlaceOverwrite`] for overwrite-only edits
    /// on files >= 64 MiB, and [`SaveStrategy::AtomicSibling`] otherwise.
    #[default]
    Smart,
    /// Stream full output to a temporary sibling file, fsync, and atomically rename.
    AtomicSibling,
    /// Patch only modified spans in place on disk (requires overwrite-only edits).
    InPlaceOverwrite,
}

/// Progress update emitted during streaming save operations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SaveProgress {
    /// Number of bytes written so far.
    pub bytes_written: u64,
    /// Total bytes expected to be written.
    pub total_bytes: u64,
}

#[derive(Debug, Clone)]
struct SliceWindow {
    inner: Arc<DocumentSnapshot>,
    offset: u64,
    len: u64,
}

impl ByteSource for SliceWindow {
    fn len(&self) -> u64 {
        self.len
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }
        let avail = (self.len - offset).min(buf.len() as u64) as usize;
        self.inner
            .read_at(self.offset.saturating_add(offset), &mut buf[..avail])
    }
}

#[derive(Debug, Clone)]
enum Backing {
    File { file: Arc<PagedFile>, path: PathBuf },
    Memory(SliceSource),
    Window(SliceWindow),
}

impl Backing {
    fn as_byte_source(&self) -> &dyn ByteSource {
        match self {
            Backing::File { file, .. } => file.as_ref(),
            Backing::Memory(slice) => slice,
            Backing::Window(window) => window,
        }
    }

    fn original_len(&self) -> u64 {
        self.as_byte_source().len()
    }

    fn path(&self) -> Option<&Path> {
        match self {
            Backing::File { path, .. } => Some(path.as_path()),
            Backing::Memory(_) | Backing::Window(_) => None,
        }
    }

    fn underlying_paged_file(&self) -> Option<&Arc<PagedFile>> {
        match self {
            Backing::File { file, .. } => Some(file),
            Backing::Window(window) => window.inner.backing.underlying_paged_file(),
            Backing::Memory(_) => None,
        }
    }
}

#[derive(Debug, Clone)]
struct UndoRecord {
    pieces: Arc<[Piece]>,
    total_len: u64,
    revision: u64,
    cursor_hint: u64,
}

/// Immutable, `Send + Sync` snapshot of a [`Document`] suitable for background
/// streaming search and format parsing without blocking the UI thread.
#[derive(Debug, Clone)]
pub struct DocumentSnapshot {
    backing: Backing,
    piece_table: PieceTableSnapshot,
}

impl DocumentSnapshot {
    /// Streams this immutable snapshot atomically to `dest` via a sibling temporary file,
    /// checking `cancel` on every chunk and emitting [`SaveProgress`] updates.
    pub fn write_atomic_to_path(
        &self,
        dest: impl AsRef<Path>,
        cancel: &AtomicBool,
        on_progress: impl FnMut(SaveProgress),
    ) -> Result<(), CoreError> {
        let total = self.len();
        write_source_range_atomic(self, 0, total, dest.as_ref(), cancel, on_progress)
    }

    /// Streams inclusive `[start..=end_inclusive]` atomically to `dest` via a sibling temporary
    /// file, returning the number of bytes written.
    pub fn write_range_atomic_to_path(
        &self,
        start: u64,
        end_inclusive: u64,
        dest: impl AsRef<Path>,
        cancel: &AtomicBool,
        on_progress: impl FnMut(SaveProgress),
    ) -> Result<u64, CoreError> {
        let total = self.len();
        if start > end_inclusive || end_inclusive >= total {
            return Err(CoreError::OutOfBounds {
                offset: end_inclusive,
                len: total,
            });
        }
        let byte_len = end_inclusive - start + 1;
        write_source_range_atomic(self, start, byte_len, dest.as_ref(), cancel, on_progress)?;
        Ok(byte_len)
    }
}

fn write_source_range_atomic(
    source: &dyn ByteSource,
    start: u64,
    total_bytes: u64,
    dest: &Path,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SaveProgress),
) -> Result<(), CoreError> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut temp = NamedTempFile::new_in(parent)?;
    if let Ok(meta) = std::fs::metadata(dest) {
        let _ = std::fs::set_permissions(temp.path(), meta.permissions());
    }

    {
        let mut writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, temp.as_file_mut());
        let buf_len = (total_bytes.min(STREAM_CHUNK_BYTES as u64) as usize).max(1);
        let mut buf = vec![0u8; buf_len];
        let mut written = 0u64;

        while written < total_bytes {
            if cancel.load(Ordering::Relaxed) {
                return Err(CoreError::Cancelled);
            }
            let to_read = (total_bytes - written).min(STREAM_CHUNK_BYTES as u64) as usize;
            let n = source.read_at(start + written, &mut buf[..to_read])?;
            if n == 0 {
                return Err(CoreError::Io(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    format!(
                        "unexpected EOF while reading byte source at offset {}",
                        start + written
                    ),
                )));
            }
            writer.write_all(&buf[..n])?;
            written += n as u64;
            on_progress(SaveProgress {
                bytes_written: written,
                total_bytes,
            });
        }
        writer.flush()?;
    }

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    temp.as_file().sync_all()?;
    persist_temp_file(temp, dest).map_err(CoreError::Io)?;
    Ok(())
}

/// Atomically persists `temp` to `dest`, falling back on Windows to closing `temp`'s handle
/// and calling `std::fs::rename` (which uses POSIX rename semantics when `dest` has an open
/// handle such as an active `PagedFile`).
pub fn persist_temp_file(temp: NamedTempFile, dest: &Path) -> std::io::Result<()> {
    #[cfg(not(windows))]
    {
        temp.persist(dest).map(|_| ()).map_err(|e| e.error)
    }
    #[cfg(windows)]
    {
        match temp.persist(dest) {
            Ok(_) => Ok(()),
            Err(err) => {
                let temp_path = err.file.into_temp_path();
                let Ok(kept_path) = temp_path.keep() else {
                    return Err(err.error);
                };
                if let Err(rename_err) = std::fs::rename(&kept_path, dest) {
                    let _ = std::fs::remove_file(&kept_path);
                    return Err(rename_err);
                }
                Ok(())
            }
        }
    }
}

impl ByteSource for DocumentSnapshot {
    fn len(&self) -> u64 {
        self.piece_table.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        self.piece_table
            .read_at(self.backing.as_byte_source(), offset, buf)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DiskFingerprint {
    len: u64,
    modified: Option<SystemTime>,
    #[cfg(unix)]
    dev: u64,
    #[cfg(unix)]
    ino: u64,
    #[cfg(not(unix))]
    creation_time: Option<u64>,
}

impl DiskFingerprint {
    fn from_metadata(meta: &Metadata) -> Self {
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                dev: meta.dev(),
                ino: meta.ino(),
            }
        }
        #[cfg(not(unix))]
        {
            #[cfg(windows)]
            let creation_time = {
                use std::os::windows::fs::MetadataExt;
                Some(meta.creation_time())
            };
            #[cfg(not(windows))]
            let creation_time = None;
            Self {
                len: meta.len(),
                modified: meta.modified().ok(),
                creation_time,
            }
        }
    }
}

#[cfg(not(unix))]
fn sample_file_edge_hash(path: &Path) -> Option<u64> {
    const SAMPLE_BYTES: usize = 4096;
    let mut file = File::open(path).ok()?;
    let len = file.metadata().ok()?.len();
    let mut hash = 0xcbf2_9ce4_8422_2325u64 ^ len;
    let mix = |h: &mut u64, bytes: &[u8]| {
        for &b in bytes {
            *h ^= u64::from(b);
            *h = h.wrapping_mul(0x0000_0100_0000_01B3);
        }
    };

    let mut buf = [0u8; SAMPLE_BYTES];
    let head_len = (len as usize).min(SAMPLE_BYTES);
    if head_len > 0 {
        let mut read = 0usize;
        while read < head_len {
            let n = file.read(&mut buf[read..head_len]).ok()?;
            if n == 0 {
                break;
            }
            read += n;
        }
        mix(&mut hash, &buf[..read]);
    }
    if len > SAMPLE_BYTES as u64 {
        let tail_start = len - SAMPLE_BYTES as u64;
        file.seek(SeekFrom::Start(tail_start)).ok()?;
        let mut read = 0usize;
        while read < SAMPLE_BYTES {
            let n = file.read(&mut buf[read..SAMPLE_BYTES]).ok()?;
            if n == 0 {
                break;
            }
            read += n;
        }
        mix(&mut hash, &buf[..read]);
    }
    Some(hash)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ExternalBaseline {
    fd: DiskFingerprint,
    path: Option<DiskFingerprint>,
    #[cfg(not(unix))]
    path_edge_hash: Option<u64>,
}

impl ExternalBaseline {
    fn capture(file: &PagedFile, path: &Path) -> Option<Self> {
        let fd_meta = file.metadata().ok()?;
        Some(Self {
            fd: DiskFingerprint::from_metadata(&fd_meta),
            path: std::fs::metadata(path)
                .ok()
                .as_ref()
                .map(DiskFingerprint::from_metadata),
            #[cfg(not(unix))]
            path_edge_hash: sample_file_edge_hash(path),
        })
    }
}

/// Editable hex document supporting multi-GB files, unlimited piece-snapshot undo/redo,
/// and atomic or in-place saving.
#[derive(Debug)]
pub struct Document {
    backing: Backing,
    piece_table: PieceTable,
    read_only: bool,
    undo_stack: Vec<UndoRecord>,
    redo_stack: Vec<UndoRecord>,
    revision: u64,
    saved_revision: u64,
    disk_fingerprint: Option<ExternalBaseline>,
    page_cache_bytes: usize,
    max_undo_steps: Option<usize>,
}

impl Document {
    /// Opens an existing file on disk via [`PagedFile`].
    pub fn open(path: impl AsRef<Path>, read_only: bool) -> Result<Self, CoreError> {
        Self::open_with_limits(path, read_only, DEFAULT_PAGE_CACHE_BYTES, None)
    }

    /// Opens an existing file on disk with explicit page-cache byte budget and undo-depth limit.
    pub fn open_with_limits(
        path: impl AsRef<Path>,
        read_only: bool,
        page_cache_bytes: usize,
        max_undo_steps: Option<usize>,
    ) -> Result<Self, CoreError> {
        let clamped_cache_bytes = page_cache_bytes.max(DEFAULT_PAGE_SIZE as usize);
        let max_pages = (clamped_cache_bytes / DEFAULT_PAGE_SIZE as usize).max(1);
        let path_buf = path.as_ref().to_path_buf();
        let paged = Arc::new(PagedFile::open_with_config(
            &path_buf,
            DEFAULT_PAGE_SIZE,
            max_pages,
        )?);
        let len = paged.len();
        let disk_fingerprint = ExternalBaseline::capture(&paged, &path_buf);
        Ok(Self {
            backing: Backing::File {
                file: paged,
                path: path_buf,
            },
            piece_table: PieceTable::new(len),
            read_only,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            revision: 0,
            saved_revision: 0,
            disk_fingerprint,
            page_cache_bytes: clamped_cache_bytes,
            max_undo_steps,
        })
    }

    /// Creates an in-memory document initialized with `bytes`.
    pub fn from_bytes(bytes: impl Into<Arc<[u8]>>, read_only: bool) -> Self {
        let slice = SliceSource::new(bytes);
        let len = slice.len();
        Self {
            backing: Backing::Memory(slice),
            piece_table: PieceTable::new(len),
            read_only,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            revision: 0,
            saved_revision: 0,
            disk_fingerprint: None,
            page_cache_bytes: DEFAULT_PAGE_CACHE_BYTES,
            max_undo_steps: None,
        }
    }

    /// Creates an empty, writable in-memory document.
    pub fn empty() -> Self {
        Self::from_bytes(Vec::new(), false)
    }

    /// Returns the backing file path, if any.
    pub fn path(&self) -> Option<&Path> {
        self.backing.path()
    }

    /// Returns `true` if the document is opened in read-only mode.
    pub fn read_only(&self) -> bool {
        self.read_only
    }

    /// Enables or disables read-only mode.
    pub fn set_read_only(&mut self, read_only: bool) {
        self.read_only = read_only;
    }

    /// Returns `true` if the document has unsaved modifications.
    pub fn is_dirty(&self) -> bool {
        self.revision != self.saved_revision
    }

    /// Returns the current revision counter (monotonically incremented per edit).
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns `true` if [`Document::undo`] can revert an edit.
    pub fn can_undo(&self) -> bool {
        !self.undo_stack.is_empty()
    }

    /// Returns `true` if [`Document::redo`] can reapply an undone edit.
    pub fn can_redo(&self) -> bool {
        !self.redo_stack.is_empty()
    }

    /// Reverts all unsaved in-memory edits (including changes past `max_undo_steps`)
    /// back to the document's original backing length and clears undo/redo history.
    pub fn revert_in_memory(&mut self) {
        self.piece_table = PieceTable::new(self.backing.original_len());
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.revision = self.saved_revision;
    }

    /// Returns the number of pieces in the underlying piece table.
    pub fn piece_count(&self) -> usize {
        self.piece_table.piece_count()
    }

    /// Returns an `O(1)` immutable snapshot for background tasks.
    pub fn snapshot(&self) -> DocumentSnapshot {
        DocumentSnapshot {
            backing: self.backing.clone(),
            piece_table: self.piece_table.snapshot(),
        }
    }

    /// Returns an `O(1)` immutable snapshot of the unmodified original backing source.
    pub fn original_snapshot(&self) -> DocumentSnapshot {
        DocumentSnapshot {
            backing: self.backing.clone(),
            piece_table: PieceTable::new(self.backing.original_len()).snapshot(),
        }
    }

    /// Returns an `O(1)` read-only [`Document`] backed by the unmodified original source.
    pub fn original_document(&self) -> Self {
        Self {
            backing: self.backing.clone(),
            piece_table: PieceTable::new(self.backing.original_len()),
            read_only: true,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            revision: 0,
            saved_revision: 0,
            disk_fingerprint: None,
            page_cache_bytes: self.page_cache_bytes,
            max_undo_steps: None,
        }
    }

    /// Returns an `O(1)` read-only [`Document`] reflecting the current (possibly edited) state.
    pub fn read_only_clone(&self) -> Self {
        Self {
            backing: self.backing.clone(),
            piece_table: self.piece_table.clone(),
            read_only: true,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            revision: self.revision,
            saved_revision: self.saved_revision,
            disk_fingerprint: None,
            page_cache_bytes: self.page_cache_bytes,
            max_undo_steps: None,
        }
    }

    /// Returns an `O(1)` zero-copy virtual [`Document`] over `[offset, offset + len)` of
    /// this document's current snapshot, supporting recursive slicing and independent editing.
    pub fn slice_document(
        &self,
        offset: u64,
        len: u64,
        read_only: bool,
    ) -> Result<Self, CoreError> {
        let total = self.len();
        let Some(end) = offset.checked_add(len) else {
            return Err(CoreError::OutOfBounds { offset, len: total });
        };
        if end > total {
            return Err(CoreError::OutOfBounds { offset, len: total });
        }
        let inner = Arc::new(self.snapshot());
        Ok(Self {
            backing: Backing::Window(SliceWindow { inner, offset, len }),
            piece_table: PieceTable::new(len),
            read_only,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            revision: 0,
            saved_revision: 0,
            disk_fingerprint: None,
            page_cache_bytes: self.page_cache_bytes,
            max_undo_steps: self.max_undo_steps,
        })
    }

    /// Resizes the file-backing LRU page cache budget (clamped to at least 1 page).
    pub fn set_page_cache_bytes(&mut self, bytes: usize) {
        let clamped = bytes.max(DEFAULT_PAGE_SIZE as usize);
        self.page_cache_bytes = clamped;
        let max_pages = (clamped / DEFAULT_PAGE_SIZE as usize).max(1);
        if let Some(file) = self.backing.underlying_paged_file() {
            file.resize_cache(max_pages);
        }
    }

    /// Drops all cached read pages for this file immediately to free memory.
    pub fn clear_page_cache(&self) {
        if let Some(file) = self.backing.underlying_paged_file() {
            file.clear_cache();
        }
    }

    /// Returns bytes currently occupied by cached read pages (0 for non-file backings).
    pub fn cached_page_bytes(&self) -> usize {
        self.backing
            .underlying_paged_file()
            .map_or(0, |file| file.cached_bytes())
    }

    /// Returns an identity token for the underlying `PagedFile` cache, if file-backed,
    /// allowing callers to deduplicate shared caches across snapshots and slice windows.
    pub fn page_cache_id(&self) -> Option<usize> {
        self.backing
            .underlying_paged_file()
            .map(|file| Arc::as_ptr(file) as usize)
    }

    /// Sets or clears the maximum undo history length, trimming oldest steps immediately if exceeded.
    pub fn set_max_undo_steps(&mut self, limit: Option<usize>) {
        self.max_undo_steps = limit;
        self.trim_undo_stack();
    }

    /// Inserts `data` at `offset`, pushing an undo snapshot.
    pub fn insert(&mut self, offset: u64, data: &[u8]) -> Result<(), CoreError> {
        self.ensure_writable()?;
        if data.is_empty() {
            if offset > self.len() {
                return Err(CoreError::OutOfBounds {
                    offset,
                    len: self.len(),
                });
            }
            return Ok(());
        }
        let prev = self.capture_record(offset);
        self.piece_table.insert(offset, data)?;
        self.commit_edit(prev);
        Ok(())
    }

    /// Overwrites bytes starting at `offset` with `data`, extending past EOF if needed.
    pub fn overwrite(&mut self, offset: u64, data: &[u8]) -> Result<(), CoreError> {
        self.ensure_writable()?;
        if data.is_empty() {
            if offset > self.len() {
                return Err(CoreError::OutOfBounds {
                    offset,
                    len: self.len(),
                });
            }
            return Ok(());
        }
        let prev = self.capture_record(offset);
        self.piece_table.overwrite(offset, data)?;
        self.commit_edit(prev);
        Ok(())
    }

    /// Overwrites multiple non-overlapping, in-bounds spans as a single atomic undoable step.
    pub fn overwrite_spans(&mut self, patches: &[(u64, Vec<u8>)]) -> Result<usize, CoreError> {
        self.ensure_writable()?;
        let mut sorted: Vec<(u64, &[u8])> = patches
            .iter()
            .filter(|(_, bytes)| !bytes.is_empty())
            .map(|(offset, bytes)| (*offset, bytes.as_slice()))
            .collect();
        if sorted.is_empty() {
            return Ok(0);
        }
        sorted.sort_by_key(|(offset, _)| *offset);

        let doc_len = self.len();
        let mut prev_end = 0u64;
        let mut has_prev = false;
        for &(offset, bytes) in &sorted {
            let Some(end) = offset.checked_add(bytes.len() as u64) else {
                return Err(CoreError::OutOfBounds {
                    offset,
                    len: doc_len,
                });
            };
            if end > doc_len {
                return Err(CoreError::OutOfBounds {
                    offset,
                    len: doc_len,
                });
            }
            if has_prev && offset < prev_end {
                return Err(CoreError::TransformError(format!(
                    "overlapping overwrite spans at 0x{offset:X}"
                )));
            }
            prev_end = end;
            has_prev = true;
        }

        let prev = self.capture_record(sorted[0].0);
        for &(offset, bytes) in &sorted {
            self.piece_table.overwrite(offset, bytes)?;
        }
        self.commit_edit(prev);
        Ok(sorted.len())
    }

    /// Deletes `len` bytes starting at `offset`.
    pub fn delete(&mut self, offset: u64, len: u64) -> Result<(), CoreError> {
        self.ensure_writable()?;
        if len == 0 {
            if offset > self.len() {
                return Err(CoreError::OutOfBounds {
                    offset,
                    len: self.len(),
                });
            }
            return Ok(());
        }
        let prev = self.capture_record(offset);
        self.piece_table.delete(offset, len)?;
        self.commit_edit(prev);
        Ok(())
    }

    /// Deletes `start..=end_inclusive` and inserts `data` at `start` as a single undo step.
    pub fn replace_range(
        &mut self,
        start: u64,
        end_inclusive: u64,
        data: &[u8],
    ) -> Result<(), CoreError> {
        self.ensure_writable()?;
        if start > end_inclusive || end_inclusive >= self.len() {
            return Err(CoreError::OutOfBounds {
                offset: end_inclusive,
                len: self.len(),
            });
        }
        let prev = self.capture_record(start);
        let del_len = end_inclusive - start + 1;
        self.piece_table.delete(start, del_len)?;
        if !data.is_empty() {
            self.piece_table.insert(start, data)?;
        }
        self.commit_edit(prev);
        Ok(())
    }

    /// Replaces the entire document contents with `data` as a single undoable step.
    pub fn replace_all(&mut self, data: &[u8]) -> Result<(), CoreError> {
        self.ensure_writable()?;
        let old_len = self.len();
        let prev = self.capture_record(0);
        if old_len > 0 {
            self.piece_table.delete(0, old_len)?;
        }
        if !data.is_empty() {
            self.piece_table.insert(0, data)?;
        }
        self.commit_edit(prev);
        Ok(())
    }

    /// Replaces non-overlapping occurrences of `match_len` bytes at `offsets` with
    /// `replacement` as a single undoable step, returning how many occurrences were replaced.
    pub fn replace_occurrences(
        &mut self,
        offsets: &[u64],
        match_len: u64,
        replacement: &[u8],
    ) -> Result<usize, CoreError> {
        self.ensure_writable()?;
        if match_len == 0 || offsets.is_empty() {
            return Ok(0);
        }

        let doc_len = self.len();
        let mut sorted = offsets.to_vec();
        sorted.sort_unstable();

        let mut filtered = Vec::with_capacity(sorted.len());
        let mut prev_end = 0u64;
        for off in sorted {
            let Some(end) = off.checked_add(match_len) else {
                continue;
            };
            if end > doc_len || off < prev_end {
                continue;
            }
            filtered.push(off);
            prev_end = end;
        }

        if filtered.is_empty() {
            return Ok(0);
        }

        let prev = self.capture_record(filtered[0]);
        self.piece_table
            .replace_sorted_non_overlapping(&filtered, match_len, replacement)?;
        self.commit_edit(prev);
        Ok(filtered.len())
    }

    /// Returns sorted, coalesced half-open `[start, end)` doc-offset ranges overlapping `[start, end)`
    /// that contain unsaved edits.
    pub fn dirty_ranges_in(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        self.piece_table.dirty_ranges_in(start, end)
    }

    /// Writes a single byte at `offset` according to `mode`.
    pub fn write_byte(&mut self, offset: u64, byte: u8, mode: EditMode) -> Result<(), CoreError> {
        match mode {
            EditMode::Overwrite => self.overwrite(offset, &[byte]),
            EditMode::Insert => self.insert(offset, &[byte]),
        }
    }

    /// Overwrites `start..=end_inclusive` with `pattern` as a single undoable edit.
    pub fn fill_range(
        &mut self,
        start: u64,
        end_inclusive: u64,
        pattern: &FillPattern,
    ) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        if start > end_inclusive || end_inclusive >= self.len() {
            return Err(CoreError::OutOfBounds {
                offset: end_inclusive,
                len: self.len(),
            });
        }
        let len = end_inclusive - start + 1;
        if len > MAX_TRANSFORM_BYTES {
            return Err(CoreError::TransformError(format!(
                "fill length {len} exceeds maximum {MAX_TRANSFORM_BYTES} bytes"
            )));
        }
        let bytes = generate_fill_bytes(pattern, len as usize)?;
        self.overwrite(start, &bytes)?;
        Ok(len)
    }

    /// Inserts `count` bytes generated from `pattern` at `offset` as a single undoable edit.
    pub fn insert_pattern(
        &mut self,
        offset: u64,
        count: u64,
        pattern: &FillPattern,
    ) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        if offset > self.len() {
            return Err(CoreError::OutOfBounds {
                offset,
                len: self.len(),
            });
        }
        if count > MAX_TRANSFORM_BYTES {
            return Err(CoreError::TransformError(format!(
                "insert length {count} exceeds maximum {MAX_TRANSFORM_BYTES} bytes"
            )));
        }
        let bytes = generate_fill_bytes(pattern, count as usize)?;
        if count == 0 {
            return Ok(0);
        }
        self.insert(offset, &bytes)?;
        Ok(count)
    }

    /// Reads `path` (bounded by [`MAX_TRANSFORM_BYTES`]) and inserts its bytes at `offset`
    /// as a single undoable edit.
    pub fn insert_file(&mut self, offset: u64, path: impl AsRef<Path>) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        if offset > self.len() {
            return Err(CoreError::OutOfBounds {
                offset,
                len: self.len(),
            });
        }
        let path = path.as_ref();
        let file = File::open(path)?;
        let len = file.metadata()?.len();
        if len > MAX_TRANSFORM_BYTES {
            return Err(CoreError::TransformError(format!(
                "file size {len} exceeds maximum {MAX_TRANSFORM_BYTES} bytes for insertion"
            )));
        }
        let mut bytes =
            Vec::with_capacity((len.min(MAX_TRANSFORM_BYTES) as usize).min(1024 * 1024));
        file.take(MAX_TRANSFORM_BYTES + 1).read_to_end(&mut bytes)?;
        if (bytes.len() as u64) > MAX_TRANSFORM_BYTES {
            return Err(CoreError::TransformError(format!(
                "file size exceeds maximum {MAX_TRANSFORM_BYTES} bytes for insertion"
            )));
        }
        if bytes.is_empty() {
            return Ok(0);
        }
        let actual = bytes.len() as u64;
        self.insert(offset, &bytes)?;
        Ok(actual)
    }

    /// Applies `transform` in place over `start..=end_inclusive` as a single undoable edit.
    pub fn transform_range(
        &mut self,
        start: u64,
        end_inclusive: u64,
        transform: &ByteTransform,
    ) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        if start > end_inclusive || end_inclusive >= self.len() {
            return Err(CoreError::OutOfBounds {
                offset: end_inclusive,
                len: self.len(),
            });
        }
        crate::transform::validate_transform(transform)?;
        let len = end_inclusive - start + 1;
        if len > MAX_TRANSFORM_BYTES {
            return Err(CoreError::TransformError(format!(
                "transform length {len} exceeds maximum {MAX_TRANSFORM_BYTES} bytes"
            )));
        }
        let mut buf = vec![0u8; len as usize];
        self.read_exact_at(start, &mut buf)?;
        apply_transform_in_place(&mut buf, transform)?;
        self.overwrite(start, &buf)?;
        Ok(len)
    }

    /// Reverts the most recent edit, returning a cursor offset hint if available.
    pub fn undo(&mut self) -> Option<u64> {
        let prev = self.undo_stack.pop()?;
        let current = UndoRecord {
            pieces: self.piece_table.pieces_arc(),
            total_len: self.piece_table.len(),
            revision: self.revision,
            cursor_hint: prev.cursor_hint,
        };
        self.redo_stack.push(current);
        self.trim_undo_stack();
        self.piece_table.restore_pieces(prev.pieces, prev.total_len);
        self.revision = prev.revision;
        Some(prev.cursor_hint)
    }

    /// Reapplies the most recently undone edit, returning a cursor offset hint if available.
    pub fn redo(&mut self) -> Option<u64> {
        let next = self.redo_stack.pop()?;
        let current = UndoRecord {
            pieces: self.piece_table.pieces_arc(),
            total_len: self.piece_table.len(),
            revision: self.revision,
            cursor_hint: next.cursor_hint,
        };
        self.undo_stack.push(current);
        self.trim_undo_stack();
        self.piece_table.restore_pieces(next.pieces, next.total_len);
        self.revision = next.revision;
        Some(next.cursor_hint)
    }

    /// Saves modifications back to the backing file.
    ///
    /// Committing a save clears undo/redo history so post-save undo cannot reference
    /// overwritten on-disk `Original` spans.
    pub fn save(
        &mut self,
        strategy: SaveStrategy,
        mut on_progress: impl FnMut(SaveProgress),
    ) -> Result<SaveStrategy, CoreError> {
        self.ensure_writable()?;
        let (paged, path) = match &self.backing {
            Backing::File { file, path } => (Arc::clone(file), path.clone()),
            Backing::Memory(_) | Backing::Window(_) => return Err(CoreError::NoBackingFile),
        };

        let resolved = match strategy {
            SaveStrategy::Smart => {
                if self.piece_table.is_overwrite_only(paged.len())
                    && self.len() >= INPLACE_THRESHOLD_BYTES
                {
                    SaveStrategy::InPlaceOverwrite
                } else {
                    SaveStrategy::AtomicSibling
                }
            }
            other => other,
        };

        match resolved {
            SaveStrategy::InPlaceOverwrite => {
                if !self.piece_table.is_overwrite_only(paged.len()) {
                    return Err(CoreError::InPlaceSaveUnavailable);
                }
                paged.verify_length_unchanged()?;

                let add_spans = self.piece_table.add_spans();
                let total_bytes: u64 = add_spans.iter().map(|&(_, _, len)| len).sum();
                let write_file = OpenOptions::new().write(true).open(&path)?;

                let mut written = 0u64;
                let mut buf = Vec::new();
                for (doc_offset, add_start, span_len) in add_spans {
                    let mut remaining = span_len;
                    let mut cur_doc = doc_offset;
                    let mut cur_add = add_start;
                    while remaining > 0 {
                        let chunk = remaining.min(STREAM_CHUNK_BYTES as u64) as usize;
                        buf.resize(chunk, 0);
                        let n = self.piece_table.read_add_buffer_at(cur_add, &mut buf);
                        write_file_all_at(&write_file, cur_doc, &buf[..n])?;
                        written += n as u64;
                        cur_doc += n as u64;
                        cur_add += n as u64;
                        remaining -= n as u64;
                        on_progress(SaveProgress {
                            bytes_written: written,
                            total_bytes,
                        });
                    }
                    paged.invalidate_range(doc_offset, span_len);
                }
                write_file.sync_data()?;
                drop(write_file);

                self.rebind_saved_file(path)?;
                Ok(SaveStrategy::InPlaceOverwrite)
            }
            SaveStrategy::AtomicSibling => {
                self.write_atomic_to_path(&path, &mut on_progress)?;
                self.rebind_saved_file(path)?;
                Ok(SaveStrategy::AtomicSibling)
            }
            SaveStrategy::Smart => unreachable!("resolved above"),
        }
    }

    /// Streams the full document to a new path atomically via a temporary sibling file
    /// and rebinds the document to `dest`.
    pub fn save_as(
        &mut self,
        dest: impl AsRef<Path>,
        mut on_progress: impl FnMut(SaveProgress),
    ) -> Result<(), CoreError> {
        let dest_path = dest.as_ref().to_path_buf();
        self.write_atomic_to_path(&dest_path, &mut on_progress)?;
        self.rebind_saved_file(dest_path)?;
        self.read_only = false;
        Ok(())
    }

    /// Rebinds the document to `path` after a background streaming save completes.
    ///
    /// Returns `Ok(true)` if the document was rebound cleanly, or `Ok(false)` if edits
    /// occurred after `saved_revision` was snapshotted (preserving newer in-memory edits
    /// and keeping the document dirty).
    pub fn finalize_saved_file(
        &mut self,
        path: PathBuf,
        saved_revision: u64,
    ) -> Result<bool, CoreError> {
        if self.revision != saved_revision {
            return Ok(false);
        }
        self.rebind_saved_file(path)?;
        self.read_only = false;
        Ok(true)
    }

    /// Checks if the backing file changed externally on disk (both via open fd and path metadata).
    pub fn check_external_modification(&self) -> Result<bool, CoreError> {
        match &self.backing {
            Backing::File { file, path } => {
                let fd_meta = file.metadata()?;
                let fd_fp = DiskFingerprint::from_metadata(&fd_meta);
                let Some(baseline) = &self.disk_fingerprint else {
                    return file.check_external_modification();
                };
                if fd_fp != baseline.fd {
                    return Ok(true);
                }
                match std::fs::metadata(path) {
                    Ok(path_meta) => {
                        let path_fp = DiskFingerprint::from_metadata(&path_meta);
                        if baseline.path.as_ref() != Some(&path_fp) {
                            return Ok(true);
                        }
                        #[cfg(not(unix))]
                        {
                            return Ok(baseline.path_edge_hash != sample_file_edge_hash(path));
                        }
                        #[cfg(unix)]
                        {
                            Ok(false)
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
                    Err(e) => Err(CoreError::Io(e)),
                }
            }
            Backing::Memory(_) | Backing::Window(_) => Ok(false),
        }
    }

    /// Updates the stored disk fingerprint to the file's current metadata so repeated
    /// external-modification prompts are suppressed until the file changes again.
    pub fn acknowledge_external_modification(&mut self) {
        if let Backing::File { file, path } = &self.backing {
            self.disk_fingerprint = ExternalBaseline::capture(file, path);
        }
    }

    /// Returns `true` if edits are purely in-place overwrites with unchanged total length.
    pub fn is_overwrite_only(&self) -> bool {
        self.piece_table
            .is_overwrite_only(self.backing.original_len())
    }

    fn ensure_writable(&self) -> Result<(), CoreError> {
        if self.read_only {
            return Err(CoreError::ReadOnly);
        }
        Ok(())
    }

    fn capture_record(&self, cursor_hint: u64) -> UndoRecord {
        UndoRecord {
            pieces: self.piece_table.pieces_arc(),
            total_len: self.piece_table.len(),
            revision: self.revision,
            cursor_hint,
        }
    }

    fn commit_edit(&mut self, prev: UndoRecord) {
        self.undo_stack.push(prev);
        self.trim_undo_stack();
        self.redo_stack.clear();
        self.revision = self.revision.saturating_add(1);
    }

    fn trim_undo_stack(&mut self) {
        if let Some(limit) = self.max_undo_steps {
            if self.undo_stack.len() > limit {
                let excess = self.undo_stack.len() - limit;
                self.undo_stack.drain(0..excess);
            }
            if self.redo_stack.len() > limit {
                let excess = self.redo_stack.len() - limit;
                self.redo_stack.drain(0..excess);
            }
        }
    }

    fn write_atomic_to_path(
        &self,
        dest: &Path,
        on_progress: &mut impl FnMut(SaveProgress),
    ) -> Result<(), CoreError> {
        let cancel = AtomicBool::new(false);
        self.snapshot()
            .write_atomic_to_path(dest, &cancel, on_progress)
    }

    fn rebind_saved_file(&mut self, path: PathBuf) -> Result<(), CoreError> {
        let max_pages = (self.page_cache_bytes / DEFAULT_PAGE_SIZE as usize).max(1);
        let paged = Arc::new(PagedFile::open_with_config(
            &path,
            DEFAULT_PAGE_SIZE,
            max_pages,
        )?);
        let len = paged.len();
        let disk_fingerprint = ExternalBaseline::capture(&paged, &path);
        self.backing = Backing::File { file: paged, path };
        self.piece_table = PieceTable::new(len);
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.saved_revision = self.revision;
        self.disk_fingerprint = disk_fingerprint;
        Ok(())
    }

    /// Reads file length directly (also exposes [`File`] compatibility helper).
    pub fn original_len(&self) -> u64 {
        self.backing.original_len()
    }
}

impl ByteSource for Document {
    fn len(&self) -> u64 {
        self.piece_table.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        self.piece_table
            .read_at(self.backing.as_byte_source(), offset, buf)
    }
}

/// Splits `source` into fixed-size chunk files (`{prefix}.part001`, ...) inside `out_dir`.
pub fn split_file_chunks(
    source: &dyn ByteSource,
    out_dir: &Path,
    prefix: &str,
    chunk_size: u64,
    max_parts: usize,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SaveProgress),
) -> Result<Vec<PathBuf>, CoreError> {
    if chunk_size == 0 {
        return Err(CoreError::TransformError(
            "split chunk size must be > 0".to_owned(),
        ));
    }
    let clean_prefix = prefix.trim();
    if clean_prefix.is_empty() {
        return Err(CoreError::TransformError(
            "split filename prefix must not be empty".to_owned(),
        ));
    }
    if clean_prefix.contains(['/', '\\', '\0']) {
        return Err(CoreError::TransformError(format!(
            "invalid split filename prefix '{clean_prefix}': must be a plain filename"
        )));
    }
    let components: Vec<_> = Path::new(clean_prefix).components().collect();
    if !matches!(components.as_slice(), [std::path::Component::Normal(_)]) {
        return Err(CoreError::TransformError(format!(
            "invalid split filename prefix '{clean_prefix}': must be a single normal filename component"
        )));
    }
    let total_bytes = source.len();
    if total_bytes == 0 {
        return Err(CoreError::TransformError(
            "cannot split an empty source".to_owned(),
        ));
    }
    let part_count_u64 = total_bytes.div_ceil(chunk_size);
    if part_count_u64 > max_parts as u64 {
        return Err(CoreError::TransformError(format!(
            "split would produce {part_count_u64} part(s), exceeding limit {max_parts}"
        )));
    }
    let part_count = part_count_u64 as usize;
    std::fs::create_dir_all(out_dir)?;

    let digits = part_count.to_string().len().max(3);
    let mut created = Vec::with_capacity(part_count);
    let mut written_total = 0u64;

    for idx in 0..part_count {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let start = (idx as u64).saturating_mul(chunk_size);
        let part_len = (total_bytes - start).min(chunk_size);
        let part_name = format!("{clean_prefix}.part{:0width$}", idx + 1, width = digits);
        let dest = out_dir.join(part_name);
        write_source_range_atomic(source, start, part_len, &dest, cancel, |p| {
            on_progress(SaveProgress {
                bytes_written: written_total + p.bytes_written,
                total_bytes,
            });
        })?;
        written_total += part_len;
        created.push(dest);
    }

    Ok(created)
}

/// Streams and concatenates `inputs` atomically into `dest`, returning total bytes written.
pub fn concatenate_files(
    inputs: &[PathBuf],
    dest: &Path,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SaveProgress),
) -> Result<u64, CoreError> {
    if inputs.is_empty() {
        return Err(CoreError::TransformError(
            "provide at least one input file to concatenate".to_owned(),
        ));
    }
    let mut total_bytes = 0u64;
    for p in inputs {
        let meta = std::fs::metadata(p)?;
        total_bytes = total_bytes.saturating_add(meta.len());
    }

    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    std::fs::create_dir_all(parent)?;
    let mut temp = NamedTempFile::new_in(parent)?;
    if let Ok(meta) = std::fs::metadata(dest) {
        let _ = std::fs::set_permissions(temp.path(), meta.permissions());
    }
    let mut written_total = 0u64;

    {
        let mut writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, temp.as_file_mut());
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        for p in inputs {
            let mut f = File::open(p)?;
            loop {
                if cancel.load(Ordering::Relaxed) {
                    return Err(CoreError::Cancelled);
                }
                let n = f.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                writer.write_all(&buf[..n])?;
                written_total += n as u64;
                on_progress(SaveProgress {
                    bytes_written: written_total,
                    total_bytes,
                });
            }
        }
        writer.flush()?;
    }

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }
    temp.as_file().sync_all()?;
    persist_temp_file(temp, dest).map_err(CoreError::Io)?;
    Ok(written_total)
}

/// Utility helper to create a sparse file of `size` bytes (used in tests and benchmarks).
pub fn create_sparse_file(path: impl AsRef<Path>, size: u64) -> Result<File, CoreError> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(true)
        .read(true)
        .write(true)
        .open(path.as_ref())?;
    file.set_len(size)?;
    Ok(file)
}
