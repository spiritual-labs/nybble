use std::fs::{File, Metadata, OpenOptions};
use std::io::{BufWriter, Read as _, Write};
#[cfg(not(unix))]
use std::io::{Seek as _, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::SystemTime;

use tempfile::NamedTempFile;

use crate::paged_file::{
    DEFAULT_CACHE_PAGES, DEFAULT_PAGE_SIZE, not_a_regular_file, write_file_all_at,
};
use crate::{
    BufferKind, ByteSource, ByteTransform, CoreError, FillPattern, MAX_TRANSFORM_BYTES, MatchRuns,
    PagedFile, PieceList, PieceTable, PieceTableSnapshot, SliceSource, apply_transform_in_place,
    generate_fill_bytes,
};

const STREAM_CHUNK_BYTES: usize = 1024 * 1024;
/// Size of the blocks in which file systems usually write to a disk.
const BLOCK_BYTES: u64 = 4096;
/// An in-place save writes each edited range on its own, unless there are more than this.
const MAX_SEPARATE_WRITES: usize = 10_000;
const INPLACE_THRESHOLD_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_PAGE_CACHE_BYTES: usize = DEFAULT_CACHE_PAGES * DEFAULT_PAGE_SIZE as usize;

/// Source of [`Document::edit_epoch`] and [`Document::original_epoch`] values. It is shared by
/// every document so an epoch never repeats within the process, even across reopened files or
/// other tabs.
static NEXT_EDIT_EPOCH: AtomicU64 = AtomicU64::new(1);

fn next_edit_epoch() -> u64 {
    NEXT_EDIT_EPOCH.fetch_add(1, Ordering::Relaxed)
}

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
    /// on files >= 64 MiB whose path still names the open file (or on smaller ones that no
    /// temporary file can be created next to; see [`Document::resolve_save_strategy`]), and
    /// [`SaveStrategy::AtomicSibling`] otherwise.
    #[default]
    Smart,
    /// Stream full output to a temporary sibling file, fsync, and atomically rename.
    AtomicSibling,
    /// Patch only modified spans in place on disk (requires overwrite-only edits and a path
    /// that still names the open file). If there are more than 10,000, the bytes between those
    /// less than 4 KiB apart are written again along with them.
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
    File {
        file: Arc<PagedFile>,
        /// The path the document was opened or saved as, as the user gave it.
        path: PathBuf,
        /// The file that `path` named then: on Unix its canonical path, with symbolic links
        /// resolved. Saves of the document's own file go here; see [`own_save_target`].
        target: PathBuf,
    },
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

    /// See [`ByteSource::verify_unmodified`].
    fn verify_unmodified(&self) -> Result<(), CoreError> {
        match self.underlying_paged_file() {
            Some(file) => file.verify_unchanged(),
            None => Ok(()),
        }
    }
}

#[derive(Debug, Clone)]
struct UndoRecord {
    pieces: PieceList,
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
    ///
    /// If `dest` is the document's own path ([`Document::path`]), the snapshot is written
    /// where [`Document::save`] writes it, and like a save this fails with
    /// [`CoreError::ExternalModification`], leaving `dest` untouched, if that file was modified
    /// on disk at all since it was opened, before or while the snapshot was streamed, or if
    /// the path came to name another file while it was streamed (as when a newer save of the
    /// document replaced the file): a snapshot never replaces a save made while it was
    /// streamed. A newer save that was made before the snapshot was streamed is replaced like
    /// any other contents of the file; [`Document::finalize_saved_file`] then keeps the
    /// document dirty.
    ///
    /// Any other `dest` is written like [`write_file_atomic`] writes it, and fails that way
    /// only if the snapshot could mix contents of its file from before and after the file was
    /// modified ([`ByteSource::verify_consistent`]): a snapshot of a file that is being
    /// appended to can still be exported, edited or not. A `dest` that names the snapshot's
    /// own file under another name (through a symbolic link, say) would discard the appended
    /// bytes, so it fails like the document's own path if that file was modified at all.
    pub fn write_atomic_to_path(
        &self,
        dest: impl AsRef<Path>,
        cancel: &AtomicBool,
        on_progress: impl FnMut(SaveProgress),
    ) -> Result<(), CoreError> {
        self.write_range_to(0, self.len(), dest.as_ref(), cancel, on_progress)
    }

    /// Streams inclusive `[start..=end_inclusive]` atomically to `dest` via a sibling temporary
    /// file, returning the number of bytes written. Fails like
    /// [`DocumentSnapshot::write_atomic_to_path`] if the backing file was modified.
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
        self.write_range_to(start, byte_len, dest.as_ref(), cancel, on_progress)?;
        Ok(byte_len)
    }

    /// Streams `len` bytes from `start` atomically to `dest`: as a save of the document's own
    /// file if `dest` is its path, or else as an ordinary output file.
    fn write_range_to(
        &self,
        start: u64,
        len: u64,
        dest: &Path,
        cancel: &AtomicBool,
        on_progress: impl FnMut(SaveProgress),
    ) -> Result<(), CoreError> {
        match &self.backing {
            // Saving the document's own file would discard any change made to it on disk, so
            // that needs the file unchanged. Nor may it replace a newer save made while it is
            // streamed: a newer save in place changes the file, and one that replaced the file
            // changes what the destination names, which is checked just before this save
            // replaces it in turn.
            Backing::File { file, path, target } if path == dest => {
                file.verify_unchanged()?;
                let out = own_file_output(file, target)?;
                let out_path = out.target().to_path_buf();
                let at_start = PathEntry::look_up(&out_path)?;
                let verify = || {
                    file.verify_unchanged()?;
                    at_start.verify_still_at(&out_path, file.len())
                };
                write_source_range_atomic(self, start, len, out, cancel, on_progress, &verify)
            }
            // Other outputs only need bytes that are consistent, unless they replace the file
            // the snapshot reads from under another name, which is checked like a save of the
            // document's own path: it too would discard what was appended to the file.
            _ => {
                let (target, existing) = resolve_output_path(dest)?;
                let replaced_file = self.backing.underlying_paged_file().filter(|file| {
                    existing.as_ref().is_some_and(|existing| {
                        file.metadata().is_ok_and(|open| same_file(&open, existing))
                    })
                });
                // Looked up as `verify_still_at` looks it up again, without following a link:
                // `existing` follows one on Windows, where the output replaces the link itself.
                let at_start = PathEntry::look_up(&target)?;
                let out_path = target.clone();
                let verify = || match replaced_file {
                    Some(file) => {
                        file.verify_unchanged()?;
                        at_start.verify_still_at(&out_path, file.len())
                    }
                    None => self.verify_consistent(),
                };
                verify()?;
                let out = AtomicFile::create_at(target, existing, NewFileMode::Shared)?;
                write_source_range_atomic(self, start, len, out, cancel, on_progress, &verify)
            }
        }
    }
}

/// What a path named when it was looked up, without following a symbolic link there: a file
/// (or link), identified as by [`same_file`], or nothing.
struct PathEntry(Option<Metadata>);

impl PathEntry {
    fn look_up(path: &Path) -> std::io::Result<Self> {
        match std::fs::symlink_metadata(path) {
            Ok(meta) => Ok(Self(Some(meta))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self(None)),
            Err(e) => Err(e),
        }
    }

    /// Fails with [`CoreError::ExternalModification`] if `path` no longer names what it named
    /// when this was looked up: another file, a file where there was none, or none where there
    /// was one. `expected_len` is the length of the file the document was read from.
    fn verify_still_at(&self, path: &Path, expected_len: u64) -> Result<(), CoreError> {
        let now = Self::look_up(path)?;
        let unchanged = match (&self.0, &now.0) {
            (Some(then), Some(now)) => same_file(then, now),
            (None, None) => true,
            _ => false,
        };
        if unchanged {
            return Ok(());
        }
        Err(CoreError::ExternalModification {
            expected_len,
            actual_len: now.0.map_or(0, |meta| meta.len()),
        })
    }
}

/// Fails with [`CoreError::ExternalModification`] if reading `pieces` over `backing` could mix
/// contents of its file from before and after the file was modified on disk; see
/// [`ByteSource::verify_consistent`].
fn verify_reads_consistent(backing: &Backing, pieces: &PieceList) -> Result<(), CoreError> {
    let Some(file) = backing.underlying_paged_file() else {
        return Ok(());
    };
    if reads_file_unedited(backing, pieces) {
        // Every byte is read from the file at its own offset, so the file as it is now is
        // read consistently unless a cached page is stale (as it is not when the file was
        // only appended to).
        file.verify_cached_pages_current()
    } else {
        // Edits are positioned against the contents the file had when it was opened, which a
        // file that only grew (a log that was appended to) still has where it is read.
        file.verify_unchanged_or_grown()
    }
}

/// Returns `true` if `pieces` read all of `backing`, each byte at its own offset, and so does
/// every snapshot below a slice window: nothing was edited.
fn reads_file_unedited(backing: &Backing, pieces: &PieceList) -> bool {
    let mut offset = 0u64;
    let in_place = pieces.iter().all(|piece| {
        let at_own_offset = piece.buffer == BufferKind::Original && piece.start == offset;
        offset += piece.len;
        at_own_offset
    });
    in_place
        && offset == backing.original_len()
        && match backing {
            Backing::Window(window) => {
                reads_file_unedited(&window.inner.backing, window.inner.piece_table.pieces())
            }
            Backing::File { .. } | Backing::Memory(_) => true,
        }
}

/// Streams `total_bytes` of `source` from `start` into `out`, syncs it, then calls
/// `verify_source` and moves `out` over its destination only if that succeeds and `cancel`
/// is still unset.
fn write_source_range_atomic(
    source: &dyn ByteSource,
    start: u64,
    total_bytes: u64,
    mut out: AtomicFile,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SaveProgress),
    verify_source: &dyn Fn() -> Result<(), CoreError>,
) -> Result<(), CoreError> {
    {
        let mut writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, out.as_file_mut());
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

    out.finish()?;
    verify_source()?;
    // Flushing to disk can take a while; a cancel meanwhile still leaves the destination alone.
    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }
    out.persist().map_err(CoreError::Io)?;
    Ok(())
}

/// Atomically persists `temp` to `dest`, falling back on Windows to closing `temp`'s handle
/// and calling `std::fs::rename` (which uses POSIX rename semantics when `dest` has an open
/// handle such as an active `PagedFile`). On Unix, the directory that holds `dest` is then
/// flushed to disk as well, so that the new file survives a crash or power loss under its
/// name.
pub fn persist_temp_file(temp: NamedTempFile, dest: &Path) -> std::io::Result<()> {
    #[cfg(not(windows))]
    {
        temp.persist(dest).map_err(|e| e.error)?;
        #[cfg(unix)]
        sync_parent_dir(dest);
        Ok(())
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

/// Mode given to a file that [`AtomicFile`] creates. A file that already exists keeps its own
/// mode, and as far as the process may set them its owner and group, when it is replaced.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NewFileMode {
    /// On Unix, `0o666` limited by the process umask (`0o644` under the usual umask `0o022`),
    /// like files created by other tools.
    #[default]
    Shared,
    /// On Unix, `0o600`: readable and writable by the owner only. For files kept in the
    /// application's own configuration directory.
    Private,
}

/// An output file that is written to a temporary file next to its destination and moved over
/// the destination in one step by [`AtomicFile::commit`], so the destination always holds
/// either its previous contents or the complete new ones. Dropping it without committing
/// deletes the temporary file.
///
/// The new file keeps the mode of the file it replaces and, as far as the process may set
/// them, its owner and group; a new destination gets the mode chosen by [`NewFileMode`].
#[derive(Debug)]
pub struct AtomicFile {
    temp: NamedTempFile,
    target: PathBuf,
    /// Metadata of the file being replaced, whose owner and mode the new file takes.
    replaced: Option<Metadata>,
}

impl AtomicFile {
    /// Starts an atomic write of `dest`, creating its parent directory if needed.
    ///
    /// On Unix, if `dest` is a symbolic link that the user controls, the file it points to is
    /// replaced and the link is kept. A link that another user could have placed to redirect
    /// the output (see [`write_file_atomic`]), at `dest` or to a directory on the way to it, is
    /// an error, as is a link that leads to no file, and a `dest` that is not a regular file or
    /// that has other hard links, which would keep the old contents.
    pub fn create(dest: &Path, mode: NewFileMode) -> std::io::Result<Self> {
        let (target, existing) = resolve_output_path(dest)?;
        Self::create_at(target, existing, mode)
    }

    /// Starts an atomic write of `target` that replaces a file with metadata `replaced`,
    /// taking its owner and mode, or creates a file with `mode` if `replaced` is `None`.
    fn create_at(
        target: PathBuf,
        replaced: Option<Metadata>,
        mode: NewFileMode,
    ) -> std::io::Result<Self> {
        let parent = parent_dir(&target);
        std::fs::create_dir_all(parent)?;
        let shared = replaced.is_none() && mode == NewFileMode::Shared;
        let temp = create_temp_file(parent, shared)?;
        Ok(Self {
            temp,
            target,
            replaced,
        })
    }

    /// Returns the path that [`AtomicFile::commit`] moves the file to.
    pub fn target(&self) -> &Path {
        &self.target
    }

    /// Returns the temporary file being written.
    pub fn as_file(&self) -> &File {
        self.temp.as_file()
    }

    /// Returns the temporary file being written.
    pub fn as_file_mut(&mut self) -> &mut File {
        self.temp.as_file_mut()
    }

    /// Flushes the written data to disk, then moves the file over its destination.
    pub fn commit(self) -> std::io::Result<()> {
        self.finish()?;
        self.persist()
    }

    /// Gives the file the owner and mode of the file it replaces, then flushes it to disk.
    /// Called once everything is written, because writing to a file clears its set-user-ID
    /// and set-group-ID bits unless the writer is privileged.
    fn finish(&self) -> std::io::Result<()> {
        if let Some(replaced) = &self.replaced {
            copy_owner_and_mode(&self.temp, replaced);
        }
        self.temp.as_file().sync_all()
    }

    /// Moves the file, which [`AtomicFile::finish`] has prepared, over its destination.
    fn persist(self) -> std::io::Result<()> {
        persist_temp_file(self.temp, &self.target)
    }
}

/// Atomically replaces `dest` with `bytes`, or creates it; see [`AtomicFile`].
///
/// On Unix a symbolic link at `dest` is written through (the file it leads to is replaced and
/// the link kept) only if its owner and links show that root or the owner of that file
/// created it, rather than another user who wants to redirect the output into a file of the
/// user's: the kernel must follow it (so `fs.protected_symlinks` applies), and every link on
/// the way must be owned by root or by the owner of the file the links lead to, have no other
/// hard links, and be in a directory that is owned by root or by that owner and is not
/// world-writable. A symbolic link to a directory on the way to that file (in `dest`, or in
/// the target of a link) is followed only if it is owned by root, by the user the process runs
/// as, or by the owner of the directory it leads to, has no other hard links, and is not in a
/// world-writable directory without the sticky bit. Writing through any other link fails with
/// [`std::io::ErrorKind::PermissionDenied`]; the file or directory it leads to can be given
/// instead.
///
/// A rename keeps a link's owner and links, so these checks cannot tell who gave a link its
/// name: a link that passes them and is in a directory that another user can write and that
/// either has no sticky bit or belongs to that user can be renamed by that user to the name of
/// the output, or of a directory on the way to it, in any directory on the same filesystem that
/// they can write, and is then followed. A link of root's to a file or directory under `/etc`,
/// kept in a group-writable project share, thus lets any member of the group redirect root's
/// outputs there.
///
/// The links are checked before the output is written. A directory or link on the way that
/// another user replaces with a link of theirs while the output is written (one who can write
/// to the directory that holds it, such as a member of the group of a group-writable
/// directory) is still followed, as other tools follow it: writing into a directory that
/// other users can change is only as safe as they are.
pub fn write_file_atomic(dest: &Path, bytes: &[u8], mode: NewFileMode) -> std::io::Result<()> {
    let mut file = AtomicFile::create(dest, mode)?;
    file.as_file_mut().write_all(bytes)?;
    file.commit()
}

/// Returns the file that writing `dest` replaces or creates, with the metadata of the file it
/// replaces, if any. On Unix a symbolic link that the user controls is followed, so that the
/// file it points to is replaced and the link kept; see [`write_file_atomic`].
fn resolve_output_path(dest: &Path) -> std::io::Result<(PathBuf, Option<Metadata>)> {
    #[cfg(unix)]
    {
        let mut links_left = MAX_LINKS;
        check_output_dir(parent_dir(dest), &mut links_left)?;
        let meta = match std::fs::symlink_metadata(dest) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok((dest.to_path_buf(), None));
            }
            Err(e) => return Err(e),
        };
        let (target, meta) = if meta.file_type().is_symlink() {
            resolve_output_link(dest, &mut links_left)?
        } else {
            (dest.to_path_buf(), meta)
        };
        if !meta.is_file() {
            return Err(not_a_regular_file(&target));
        }
        let links = hard_link_count(&meta);
        if links > 1 {
            return Err(hard_links_error(links, "write to another file"));
        }
        Ok((target, Some(meta)))
    }
    #[cfg(not(unix))]
    {
        let existing = std::fs::metadata(dest).ok().filter(Metadata::is_file);
        Ok((dest.to_path_buf(), existing))
    }
}

/// Returns the canonical path and metadata of the file that the output symbolic link `link`
/// leads to, if writing through it is safe; see [`write_file_atomic`]. The links on the way
/// to the directory that holds `link` must have been checked already ([`check_output_dir`]);
/// `links_left` counts down the links followed.
///
/// Resolving the link only in userspace (`canonicalize`) would bypass the kernel's protection
/// for links in shared directories such as `/tmp`, and would let any user who can create
/// files where an output is written redirect it into a file of the user's.
#[cfg(unix)]
fn resolve_output_link(
    link: &Path,
    links_left: &mut usize,
) -> std::io::Result<(PathBuf, Metadata)> {
    use std::os::unix::fs::MetadataExt;
    let context = |e: std::io::Error| {
        std::io::Error::new(
            e.kind(),
            format!("cannot write through symbolic link {}: {e}", link.display()),
        )
    };
    // The kernel follows the link here, refusing links that fs.protected_symlinks forbids.
    let followed = std::fs::metadata(link).map_err(context)?;
    if !followed.is_file() {
        return Err(not_a_regular_file(link));
    }
    if !link_chain_is_owned(link, followed.uid(), links_left).map_err(context)? {
        return Err(untrusted_link_error(link, "file"));
    }
    let target = std::fs::canonicalize(link).map_err(context)?;
    let meta = std::fs::symlink_metadata(&target).map_err(context)?;
    if !(meta.is_file() && meta.dev() == followed.dev() && meta.ino() == followed.ino()) {
        return Err(context(std::io::Error::other(
            "it changed while it was being resolved",
        )));
    }
    Ok((target, meta))
}

/// Returns `true` if every symbolic link on the way from `link` to the file it leads to,
/// owned by `owner`, is itself owned by root or `owner`, has no other hard links, and is in a
/// directory that is owned by root or `owner` and is not world-writable, and if no link to a
/// directory on the way from one of them to the next is one that [`untrusted_dir_link`]
/// refuses. The links on the way to the directory that holds `link` must have been checked
/// already; `links_left` counts down the links followed.
///
/// Only root can give a file to another user, so a link owned by root or `owner` was created
/// by one of them, but not necessarily given its name by one of them. Another user who can
/// write to its directory, such as a member of the group of a group-writable directory (a
/// `2775` project share), can have put it there under another name as a hard link to a link
/// of root's elsewhere on the same filesystem (under `/etc`, say), wherever
/// `fs.protected_hardlinks` is off; a link with other hard links is refused for that reason. A
/// link in a world-writable directory such as `/tmp` is refused even without them. A rename,
/// though, keeps the link's owner and its single link: a link of root's or `owner`'s in a
/// directory that another user can write (and that has no sticky bit) can be renamed by them
/// to the output's name, in any directory on the same filesystem that they can write, and is
/// then trusted.
#[cfg(unix)]
fn link_chain_is_owned(link: &Path, owner: u32, links_left: &mut usize) -> std::io::Result<bool> {
    use std::os::unix::fs::MetadataExt;
    let trusted = |uid: u32| uid == 0 || uid == owner;
    let mut path = link.to_path_buf();
    loop {
        let meta = std::fs::symlink_metadata(&path)?;
        if !meta.file_type().is_symlink() {
            return Ok(true);
        }
        *links_left = links_left.checked_sub(1).ok_or_else(too_many_links)?;
        let dir = parent_dir(&path).to_path_buf();
        let dir_meta = std::fs::metadata(&dir)?;
        if !trusted(meta.uid())
            || meta.nlink() > 1
            || dir_meta.mode() & 0o002 != 0
            || !trusted(dir_meta.uid())
        {
            return Ok(false);
        }
        // The kernel goes on from the link's directory along the target (from `/` if it is
        // absolute) up to its last component, the next link or the file. Joining an absolute
        // target replaces the directory.
        let target = std::fs::read_link(&path)?;
        if let Some(target_dir) = target.parent()
            && untrusted_dir_link(&dir, target_dir, links_left)?.is_some()
        {
            return Ok(false);
        }
        path = dir.join(target);
    }
}

/// As many symbolic links as Linux follows in one path before failing with `ELOOP`: the
/// links on the way to one output are counted against this limit as the kernel counts them,
/// each time it follows one.
#[cfg(unix)]
const MAX_LINKS: usize = 40;

#[cfg(unix)]
fn too_many_links() -> std::io::Error {
    std::io::Error::other("too many levels of symbolic links")
}

/// Error for an output that would be written through the symbolic link `link`, which another
/// user could have placed; `leads_to` names what it leads to ("file" or "directory").
#[cfg(unix)]
fn untrusted_link_error(link: &Path, leads_to: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        format!(
            "not writing through symbolic link {}, which another user could have placed to \
             redirect the output; write to the {leads_to} it leads to instead",
            link.display()
        ),
    )
}

/// Fails with [`std::io::ErrorKind::PermissionDenied`] if a symbolic link on the way to the
/// directory `dir`, where an output is to be written, could have been placed by another user
/// to redirect the output into another directory; see [`untrusted_dir_link`]. `links_left`
/// counts down the links followed.
#[cfg(unix)]
fn check_output_dir(dir: &Path, links_left: &mut usize) -> std::io::Result<()> {
    match untrusted_dir_link(Path::new(""), dir, links_left)? {
        Some(link) => Err(untrusted_link_error(&link, "directory")),
        None => Ok(()),
    }
}

/// Returns the first symbolic link met on the way from the directory `base` along the path
/// `rest` (from `/` if `rest` is absolute), or on the way along the target of a link met
/// there, that another user could have placed to redirect an output into another directory,
/// if there is one. The links on the way to `base` itself must have been checked already.
/// `links_left` counts down the links followed, as the kernel counts them when it resolves
/// `base.join(rest)`: once each time it follows one. Directories that do not exist are
/// skipped: an output there either fails or creates them, as directories.
///
/// A link to a directory is trusted if it is owned by root, by the user the process runs as,
/// or by the owner of the directory it leads to (it then leads only into a directory of the
/// user who created it), has no other hard links (see [`link_chain_is_owned`]), and is not in
/// a world-writable directory without the sticky bit, where anyone can replace it. Its owner
/// need not have given it its name, though: such a link in a directory that another user can
/// write and that either has no sticky bit or belongs to that user can be renamed by them to the
/// name of a directory on the way to an output, in any directory on the same filesystem that
/// they can write, and is then trusted.
#[cfg(unix)]
fn untrusted_dir_link(
    base: &Path,
    rest: &Path,
    links_left: &mut usize,
) -> std::io::Result<Option<PathBuf>> {
    use std::os::unix::fs::MetadataExt;
    let mut path = base.to_path_buf();
    for component in rest.components() {
        path.push(component);
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => return Err(e),
        };
        if !meta.file_type().is_symlink() {
            continue;
        }
        *links_left = links_left.checked_sub(1).ok_or_else(too_many_links)?;
        // The kernel follows the link here, refusing links that fs.protected_symlinks forbids.
        let leads_to = std::fs::metadata(&path)?;
        let link_dir = parent_dir(&path);
        let link_dir_mode = std::fs::metadata(link_dir)?.mode();
        let owner = meta.uid();
        let trusted_owner = owner == 0 || owner == leads_to.uid() || owner == process_user()?;
        let replaceable_by_anyone = link_dir_mode & 0o1002 == 0o002;
        if !trusted_owner || meta.nlink() > 1 || replaceable_by_anyone {
            return Ok(Some(path));
        }
        // The kernel goes on from the link's directory, whose own links are on the way
        // checked here, along the target (from `/` if it is absolute).
        let target = std::fs::read_link(&path)?;
        if let Some(link) = untrusted_dir_link(link_dir, &target, links_left)? {
            return Ok(Some(link));
        }
    }
    Ok(None)
}

/// Returns the user that the files the process creates belong to. std has no `geteuid`, but
/// Linux, macOS and the BSDs make that user the owner of a new pipe.
#[cfg(unix)]
fn process_user() -> std::io::Result<u32> {
    use std::os::fd::OwnedFd;
    use std::os::unix::fs::MetadataExt;
    let (reader, _writer) = std::io::pipe()?;
    Ok(File::from(OwnedFd::from(reader)).metadata()?.uid())
}

/// Returns the number of hard links to the file described by `meta`, or 1 where std cannot
/// tell (outside Unix).
fn hard_link_count(meta: &Metadata) -> u64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.nlink()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        1
    }
}

/// Returns the number of hard links to the regular file at `path`, which replacing it would
/// leave with the old contents, or 1 if `path` is not a regular file.
fn replaced_file_links(path: &Path) -> u64 {
    std::fs::symlink_metadata(path)
        .ok()
        .filter(Metadata::is_file)
        .map_or(1, |meta| hard_link_count(&meta))
}

/// Error for replacing a file that has `links` hard links: the other links would keep the
/// old contents. Such a file is only ever changed in place.
fn hard_links_error(links: u64, hint: &str) -> std::io::Error {
    std::io::Error::other(format!(
        "the file has {links} hard links, and replacing it would leave the other links with \
         the old contents; {hint}"
    ))
}

/// What to do instead of replacing a document's own file that has other hard links.
const OWN_FILE_HARD_LINKS_HINT: &str =
    "edits that only overwrite bytes are saved in place, other edits need Save As";

/// Returns where a save of a document's own file writes, and whether that path names the
/// file the document was read from, open as `paged`. `target` is the path that file had,
/// with symbolic links resolved, when the document was opened or last saved.
///
/// While `target` leads to the open file, the save goes to the open file's path, found by
/// resolving symbolic links in `target` again in case the file was moved behind a link.
/// Otherwise the file was replaced, deleted or swapped for a symbolic link since, and the
/// save replaces whatever is at `target` itself, without following a link put there: a save
/// is never redirected to a file the document was not read from.
fn own_save_target(paged: &PagedFile, target: &Path) -> (PathBuf, bool) {
    let names_open_file = |path: &Path| path_names_open_file(paged, path).unwrap_or(false);
    #[cfg(unix)]
    {
        if let Ok(real) = std::fs::canonicalize(target)
            && real != target
            && names_open_file(&real)
        {
            return (real, true);
        }
    }
    (target.to_path_buf(), names_open_file(target))
}

/// Starts the atomic replacement of a document's own file, open as `paged` and last opened
/// or saved as `target`; see [`own_save_target`].
fn own_file_output(paged: &PagedFile, target: &Path) -> Result<AtomicFile, CoreError> {
    let (dest, _) = own_save_target(paged, target);
    // The file being replaced is normally the open file itself. A symbolic link put in its
    // place is replaced rather than followed, and a deleted file is created again.
    let template = match std::fs::symlink_metadata(&dest) {
        Ok(meta) if meta.is_file() => {
            let links = hard_link_count(&meta);
            if links > 1 {
                return Err(CoreError::Io(hard_links_error(
                    links,
                    OWN_FILE_HARD_LINKS_HINT,
                )));
            }
            meta
        }
        Ok(meta) if !meta.file_type().is_symlink() => {
            return Err(CoreError::Io(not_a_regular_file(&dest)));
        }
        _ => paged.metadata()?,
    };
    Ok(AtomicFile::create_at(
        dest,
        Some(template),
        NewFileMode::Shared,
    )?)
}

/// Opens the file at `path` for a document. Returns it with the path to save it to: on Unix
/// the canonical path of `path`, with symbolic links resolved, if that names the opened
/// file, and otherwise `path` itself.
fn open_backing_file(path: &Path, max_pages: usize) -> Result<(PagedFile, PathBuf), CoreError> {
    let paged = PagedFile::open_with_config(path, DEFAULT_PAGE_SIZE, max_pages)?;
    #[cfg(unix)]
    {
        if let Ok(real) = std::fs::canonicalize(path)
            && path_names_open_file(&paged, &real).unwrap_or(false)
        {
            return Ok((paged, real));
        }
    }
    Ok((paged, path.to_path_buf()))
}

/// Returns the directory that contains `path` (`.` for a bare file name).
fn parent_dir(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Flushes the directory that holds `path` to disk after a rename into it. Errors are
/// ignored: the rename has already taken effect, and some filesystems cannot sync
/// directories.
#[cfg(unix)]
fn sync_parent_dir(path: &Path) {
    if let Ok(dir) = File::open(parent_dir(path)) {
        let _ = dir.sync_all();
    }
}

/// Creates a temporary file in `dir`: on Unix with mode `0o666` limited by the umask if
/// `shared`, and `0o600` otherwise.
fn create_temp_file(dir: &Path, shared: bool) -> std::io::Result<NamedTempFile> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // The umask applies to the mode given at creation. A replacement stays private until
        // it gets the replaced file's owner and then its mode, so it is never readable by
        // more users than that file was.
        let mode = if shared { 0o666 } else { 0o600 };
        tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(mode))
            .tempfile_in(dir)
    }
    #[cfg(not(unix))]
    {
        let _ = shared;
        NamedTempFile::new_in(dir)
    }
}

/// Returns `true` if no temporary file can be created next to `path` for lack of permission,
/// so that an atomic replacement of `path` would fail before writing anything.
fn temp_file_denied_next_to(path: &Path) -> bool {
    matches!(
        create_temp_file(parent_dir(path), false),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied
    )
}

/// Gives `temp` the permissions recorded in `template`, as far as permitted.
#[cfg(not(unix))]
fn copy_owner_and_mode(temp: &NamedTempFile, template: &Metadata) {
    let _ = std::fs::set_permissions(temp.path(), template.permissions());
}

/// Gives `temp` the owner, group and mode recorded in `template`, as far as permitted.
#[cfg(unix)]
fn copy_owner_and_mode(temp: &NamedTempFile, template: &Metadata) {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, fchown};
    let file = temp.as_file();
    let (uid, gid) = (template.uid(), template.gid());
    let Ok(created) = file.metadata() else {
        return;
    };
    if (created.uid(), created.gid()) != (uid, gid) && fchown(file, Some(uid), Some(gid)).is_err() {
        // Only a privileged process can give a file away, but an owner can still choose any
        // group it belongs to.
        let _ = fchown(file, None, Some(gid));
    }
    // The mode is set after the owner because changing the owner clears the set-user-ID and
    // set-group-ID bits. Those bits are dropped when the owner or group could not be kept,
    // so saving never makes a program run as a different user or group than before.
    let mut mode = template.mode() & 0o7777;
    match file.metadata() {
        Ok(now) => {
            if now.uid() != uid {
                mode &= !0o4000;
            }
            if now.gid() != gid {
                mode &= !0o2000;
            }
        }
        Err(_) => mode &= !0o6000,
    }
    let _ = file.set_permissions(std::fs::Permissions::from_mode(mode));
}

impl ByteSource for DocumentSnapshot {
    fn len(&self) -> u64 {
        self.piece_table.len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        self.piece_table
            .read_at(self.backing.as_byte_source(), offset, buf)
    }

    fn verify_consistent(&self) -> Result<(), CoreError> {
        verify_reads_consistent(&self.backing, self.piece_table.pieces())
    }

    fn verify_unmodified(&self) -> Result<(), CoreError> {
        self.backing.verify_unmodified()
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

/// Returns `true` if `a` and `b` (metadata of two handles or paths) describe the same file.
///
/// Unix compares device and inode numbers. std offers no stable file identity elsewhere
/// (on Windows the volume serial number and file index are still unstable APIs), so there
/// two files count as the same when their length, modification time and creation time all
/// match; a replacement that matches the original in all three is not told apart.
fn same_file(a: &Metadata, b: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        DiskFingerprint::from_metadata(a) == DiskFingerprint::from_metadata(b)
    }
}

/// Returns `true` if `path` (following symlinks) still names the file open as `paged`,
/// and `false` if it names another file (after a rename-replace or symlink swap) or none.
fn path_names_open_file(paged: &PagedFile, path: &Path) -> Result<bool, CoreError> {
    let open_meta = paged.metadata()?;
    match std::fs::metadata(path) {
        Ok(path_meta) => Ok(same_file(&open_meta, &path_meta)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(CoreError::Io(e)),
    }
}

/// Error for an in-place save whose path no longer names the open file.
fn replaced_path_error(paged: &PagedFile, path: &Path) -> CoreError {
    match std::fs::metadata(path) {
        Ok(meta) => CoreError::ExternalModification {
            expected_len: paged.len(),
            actual_len: meta.len(),
        },
        Err(e) => CoreError::Io(e),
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

/// How a document's path looked when the document was opened or saved, or when a change
/// at the path was last acknowledged. Changes to the open file itself are detected by its
/// [`PagedFile`], which cannot be acknowledged away.
#[derive(Debug, Clone, PartialEq, Eq)]
struct ExternalBaseline {
    path: Option<DiskFingerprint>,
    #[cfg(not(unix))]
    path_edge_hash: Option<u64>,
}

impl ExternalBaseline {
    /// A baseline that no state of the path matches, so that the path is reported as
    /// changed until that is acknowledged.
    fn unmatched() -> Self {
        Self {
            path: None,
            #[cfg(not(unix))]
            path_edge_hash: None,
        }
    }

    fn capture(path: &Path) -> Self {
        Self {
            path: std::fs::metadata(path)
                .ok()
                .as_ref()
                .map(DiskFingerprint::from_metadata),
            #[cfg(not(unix))]
            path_edge_hash: sample_file_edge_hash(path),
        }
    }

    /// Returns `true` if `path` no longer looks the way it did when this was captured.
    fn path_changed(&self, path: &Path) -> Result<bool, CoreError> {
        match std::fs::metadata(path) {
            Ok(path_meta) => {
                let path_fp = DiskFingerprint::from_metadata(&path_meta);
                let meta_changed = self.path.as_ref() != Some(&path_fp);
                #[cfg(not(unix))]
                {
                    Ok(meta_changed || self.path_edge_hash != sample_file_edge_hash(path))
                }
                #[cfg(unix)]
                {
                    Ok(meta_changed)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(true),
            Err(e) => Err(CoreError::Io(e)),
        }
    }
}

/// How the file backing a [`Document`] changed on disk; see [`Document::external_change`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ExternalChange {
    /// No change was detected.
    #[default]
    None,
    /// The path now names a different file, or none: it was replaced (for example by an
    /// atomic rename) or deleted. The open file still holds the bytes the document shows, so
    /// the buffer stays intact and saving writes all of it to the path.
    PathChanged,
    /// The open file itself was rewritten in place, so its unedited bytes can no longer be
    /// read consistently. Saving fails until the document is reloaded or, if `same_len`,
    /// rebased with [`Document::rebase_onto_modified_file`].
    FileModified {
        /// Whether the file still has the length it had when it was opened.
        same_len: bool,
    },
    /// The open file grew, as a log or a capture that is appended to does, and the pages the
    /// document has cached from it still match it (see [`Document::external_change`]). The
    /// document reads the file only up to the length it had when it was opened, so its edits
    /// can still be saved to another file ([`Document::save_as`]) or exported; saving its own
    /// file, which would discard the appended bytes, fails until the document is reloaded.
    Appended,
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
    /// Changes (to a never-reused value) on every mutation; see [`Document::edit_epoch`].
    edit_epoch: u64,
    /// Changes (to a never-reused value) only when `backing` does; see
    /// [`Document::original_epoch`].
    original_epoch: u64,
    /// Set when a background save wrote an older state of this document over its own file
    /// while newer edits were made; keeps the document dirty until the next save, or turns
    /// into a reported path change if the edits are reverted.
    disk_out_of_sync: bool,
    disk_fingerprint: Option<ExternalBaseline>,
    page_cache_bytes: usize,
    max_undo_steps: Option<usize>,
    /// Minimum length for which [`SaveStrategy::Smart`] saves overwrite-only edits in place.
    in_place_threshold: u64,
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
        let (paged, target) = open_backing_file(&path_buf, max_pages)?;
        let len = paged.len();
        let disk_fingerprint = Some(ExternalBaseline::capture(&target));
        Ok(Self {
            backing: Backing::File {
                file: Arc::new(paged),
                path: path_buf,
                target,
            },
            piece_table: PieceTable::new(len),
            read_only,
            undo_stack: Vec::new(),
            redo_stack: Vec::new(),
            revision: 0,
            saved_revision: 0,
            edit_epoch: next_edit_epoch(),
            original_epoch: next_edit_epoch(),
            disk_out_of_sync: false,
            disk_fingerprint,
            page_cache_bytes: clamped_cache_bytes,
            max_undo_steps,
            in_place_threshold: INPLACE_THRESHOLD_BYTES,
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
            edit_epoch: next_edit_epoch(),
            original_epoch: next_edit_epoch(),
            disk_out_of_sync: false,
            disk_fingerprint: None,
            page_cache_bytes: DEFAULT_PAGE_CACHE_BYTES,
            max_undo_steps: None,
            in_place_threshold: INPLACE_THRESHOLD_BYTES,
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
        self.revision != self.saved_revision || self.disk_out_of_sync
    }

    /// Returns the undo-aware revision counter used for dirty tracking.
    ///
    /// Edits increment it and undo/redo restore earlier values, so two equal revisions do
    /// not imply equal contents (undo followed by a different edit reuses a revision). Use
    /// [`Document::edit_epoch`] to tell whether a document changed since a snapshot.
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// Returns a token that changes on every mutation of this document (edits, undo, redo,
    /// [`Document::revert_in_memory`], [`Document::rebase_onto_modified_file`], and the
    /// rebinds done by saves) and is never restored or reused, unlike [`Document::revision`].
    ///
    /// Record it alongside a [`Document::snapshot`]: results computed from that snapshot
    /// still describe the document only while `edit_epoch()` returns the same value.
    pub fn edit_epoch(&self) -> u64 {
        self.edit_epoch
    }

    /// Returns a token for the contents that the unsaved edits start from, those of
    /// [`Document::original_snapshot`]. It changes when a save rebinds the document to the
    /// saved file and in [`Document::rebase_onto_modified_file`], but not in edits, undo, redo
    /// or [`Document::revert_in_memory`], and like [`Document::edit_epoch`] it is never reused.
    pub fn original_epoch(&self) -> u64 {
        self.original_epoch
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
    ///
    /// The document then holds the contents its file had when it was opened or last saved.
    /// If a background save has since written an older state of the document to its path
    /// (see [`Document::finalize_saved_file`]), the path no longer holds those contents:
    /// that is then reported as [`ExternalChange::PathChanged`] until it is acknowledged or
    /// the document is saved, as when another program replaces the file.
    pub fn revert_in_memory(&mut self) {
        self.piece_table = PieceTable::new(self.backing.original_len());
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.revision = self.saved_revision;
        if std::mem::take(&mut self.disk_out_of_sync) {
            self.disk_fingerprint = Some(ExternalBaseline::unmatched());
        }
        self.edit_epoch = next_edit_epoch();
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
            edit_epoch: next_edit_epoch(),
            original_epoch: self.original_epoch,
            disk_out_of_sync: false,
            disk_fingerprint: None,
            page_cache_bytes: self.page_cache_bytes,
            max_undo_steps: None,
            in_place_threshold: INPLACE_THRESHOLD_BYTES,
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
            edit_epoch: next_edit_epoch(),
            original_epoch: self.original_epoch,
            disk_out_of_sync: self.disk_out_of_sync,
            disk_fingerprint: None,
            page_cache_bytes: self.page_cache_bytes,
            max_undo_steps: None,
            in_place_threshold: self.in_place_threshold,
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
            edit_epoch: next_edit_epoch(),
            original_epoch: next_edit_epoch(),
            disk_out_of_sync: false,
            disk_fingerprint: None,
            page_cache_bytes: self.page_cache_bytes,
            max_undo_steps: self.max_undo_steps,
            in_place_threshold: INPLACE_THRESHOLD_BYTES,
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

    /// Test hook: lowers the 64 MiB minimum length for which [`SaveStrategy::Smart`] saves
    /// overwrite-only edits in place, so tests can exercise that path with small files.
    #[doc(hidden)]
    pub fn set_in_place_threshold_for_tests(&mut self, bytes: u64) {
        self.in_place_threshold = bytes;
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

    /// Replaces all `matches` with `replacement` as a single undoable step, returning how many
    /// were replaced.
    pub fn replace_occurrences(
        &mut self,
        matches: &MatchRuns,
        replacement: &[u8],
    ) -> Result<u64, CoreError> {
        self.ensure_writable()?;
        let Some(first) = matches.runs().first() else {
            return Ok(0);
        };
        let prev = self.capture_record(first.start);
        self.piece_table.replace_matches(matches, replacement)?;
        self.commit_edit(prev);
        Ok(matches.count())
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
            pieces: self.piece_table.pieces().clone(),
            total_len: self.piece_table.len(),
            revision: self.revision,
            cursor_hint: prev.cursor_hint,
        };
        self.redo_stack.push(current);
        self.trim_undo_stack();
        self.piece_table.restore_pieces(prev.pieces, prev.total_len);
        self.revision = prev.revision;
        self.edit_epoch = next_edit_epoch();
        Some(prev.cursor_hint)
    }

    /// Reapplies the most recently undone edit, returning a cursor offset hint if available.
    pub fn redo(&mut self) -> Option<u64> {
        let next = self.redo_stack.pop()?;
        let current = UndoRecord {
            pieces: self.piece_table.pieces().clone(),
            total_len: self.piece_table.len(),
            revision: self.revision,
            cursor_hint: next.cursor_hint,
        };
        self.undo_stack.push(current);
        self.trim_undo_stack();
        self.piece_table.restore_pieces(next.pieces, next.total_len);
        self.revision = next.revision;
        self.edit_epoch = next_edit_epoch();
        Some(next.cursor_hint)
    }

    /// Returns the strategy [`Document::save`] would use for `strategy` right now, or the
    /// error it would return before writing to the file.
    ///
    /// A save writes the file the document was opened or saved as: if the path was a
    /// symbolic link, the file it pointed to then, whose path was resolved at that time, and
    /// the link is kept. Repointing the link later does not redirect the save.
    ///
    /// [`SaveStrategy::Smart`] resolves to [`SaveStrategy::InPlaceOverwrite`] only for
    /// overwrite-only edits whose file is still at that path, on documents of at least
    /// 64 MiB or where no temporary file can be created next to the file for lack of
    /// permission (in a directory the user may not write to, although the file is writable),
    /// and to [`SaveStrategy::AtomicSibling`] otherwise. To tell whether a temporary file can
    /// be created for a smaller document with such edits, it creates a private one next to
    /// the file and deletes it at once. An explicit [`SaveStrategy::InPlaceOverwrite`] fails
    /// with [`CoreError::ExternalModification`] if the path now names a different file
    /// (after a rename-replace or symlink swap).
    ///
    /// On Unix, a file with more than one hard link is never replaced, since its other links
    /// would keep the old contents: [`SaveStrategy::Smart`] saves overwrite-only edits to it
    /// in place whatever its size, and saving other edits, or an explicit
    /// [`SaveStrategy::AtomicSibling`], fails with [`CoreError::Io`].
    ///
    /// Every strategy fails with [`CoreError::ExternalModification`] while the open file
    /// itself has been modified in place ([`ExternalChange::FileModified`]) or has grown
    /// ([`ExternalChange::Appended`]).
    pub fn resolve_save_strategy(&self, strategy: SaveStrategy) -> Result<SaveStrategy, CoreError> {
        self.ensure_writable()?;
        let Backing::File { file, target, .. } = &self.backing else {
            return Err(CoreError::NoBackingFile);
        };
        // Unedited bytes come from the open file; if it was rewritten in place, they would
        // mix stale cached pages with new contents, whichever strategy is used.
        file.verify_unchanged()?;
        let overwrite_only = self.piece_table.is_overwrite_only(file.len());
        let refuse_hard_links =
            |links: u64| CoreError::Io(hard_links_error(links, OWN_FILE_HARD_LINKS_HINT));
        match strategy {
            SaveStrategy::Smart => {
                let (dest, names_open_file) = own_save_target(file, target);
                let links = replaced_file_links(&dest);
                if overwrite_only
                    && names_open_file
                    && (self.len() >= self.in_place_threshold
                        || links > 1
                        || temp_file_denied_next_to(&dest))
                {
                    Ok(SaveStrategy::InPlaceOverwrite)
                } else if links > 1 {
                    Err(refuse_hard_links(links))
                } else {
                    Ok(SaveStrategy::AtomicSibling)
                }
            }
            SaveStrategy::InPlaceOverwrite => {
                if !overwrite_only {
                    return Err(CoreError::InPlaceSaveUnavailable);
                }
                let (dest, names_open_file) = own_save_target(file, target);
                if !names_open_file {
                    return Err(replaced_path_error(file, &dest));
                }
                Ok(SaveStrategy::InPlaceOverwrite)
            }
            SaveStrategy::AtomicSibling => {
                let links = replaced_file_links(&own_save_target(file, target).0);
                if links > 1 {
                    return Err(refuse_hard_links(links));
                }
                Ok(SaveStrategy::AtomicSibling)
            }
        }
    }

    /// Saves modifications back to the backing file with the strategy
    /// [`Document::resolve_save_strategy`] picks for `strategy`, returning the one used.
    ///
    /// An in-place save checks again, on the handle it writes through, that the path still
    /// names the open file. If it does not, [`SaveStrategy::Smart`] streams the whole
    /// document to the path atomically instead, while an explicit
    /// [`SaveStrategy::InPlaceOverwrite`] fails with [`CoreError::ExternalModification`].
    /// Any save fails the same way, without writing, if the open file itself was modified
    /// in place; reload the document or call [`Document::rebase_onto_modified_file`] first.
    /// That includes a file that only grew, whose appended bytes a save would discard;
    /// [`Document::save_as`] can still save the edits to another file then.
    ///
    /// Committing a save clears undo/redo history so post-save undo cannot reference
    /// overwritten on-disk `Original` spans.
    pub fn save(
        &mut self,
        strategy: SaveStrategy,
        mut on_progress: impl FnMut(SaveProgress),
    ) -> Result<SaveStrategy, CoreError> {
        let resolved = self.resolve_save_strategy(strategy)?;
        let (paged, path, target) = match &self.backing {
            Backing::File { file, path, target } => {
                (Arc::clone(file), path.clone(), target.clone())
            }
            Backing::Memory(_) | Backing::Window(_) => return Err(CoreError::NoBackingFile),
        };

        if resolved == SaveStrategy::InPlaceOverwrite {
            // The path may have been replaced since it was resolved: only write through a
            // handle that is verified to be the open file.
            let (dest, _) = own_save_target(&paged, &target);
            let write_file = match OpenOptions::new().write(true).open(&dest) {
                Ok(file) if same_file(&file.metadata()?, &paged.metadata()?) => Some(file),
                Ok(_) => None,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(e) => return Err(CoreError::Io(e)),
            };
            if let Some(write_file) = write_file {
                paged.verify_unchanged()?;
                let mut ranges = self.dirty_ranges_in(0, self.len());
                if ranges.len() > MAX_SEPARATE_WRITES {
                    // One write for each of millions of replaced matches can take seconds, so
                    // those less than a block apart are written together with the bytes between
                    // them. Fewer edits are not, since another program may be changing those
                    // bytes.
                    ranges.dedup_by(|next, previous| {
                        let is_close = next.0 - previous.1 < BLOCK_BYTES;
                        if is_close {
                            previous.1 = next.1;
                        }
                        is_close
                    });
                    // The file may hold newer bytes between the edits than the cached pages.
                    paged.clear_cache();
                }
                let result = self.write_ranges(&write_file, &ranges, on_progress);
                // Slices and snapshots of this file read through the same cache, and so does
                // this document if a write failed after others had changed the file.
                paged.clear_cache();
                result?;
                write_file.sync_data()?;
                drop(write_file);

                self.rebind_saved_file(path)?;
                return Ok(SaveStrategy::InPlaceOverwrite);
            }
            if strategy == SaveStrategy::InPlaceOverwrite {
                return Err(replaced_path_error(&paged, &dest));
            }
        }

        self.write_atomic_to_path(&path, &mut on_progress)?;
        self.rebind_saved_file(path)?;
        Ok(SaveStrategy::AtomicSibling)
    }

    /// Writes `ranges` of this document to the same offsets of `file`.
    fn write_ranges(
        &self,
        file: &File,
        ranges: &[(u64, u64)],
        mut on_progress: impl FnMut(SaveProgress),
    ) -> Result<(), CoreError> {
        let total_bytes = ranges.iter().map(|(start, end)| end - start).sum();
        let mut bytes_written = 0;
        let mut buf = Vec::new();
        for &(mut start, end) in ranges {
            while start < end {
                let chunk = (end - start).min(STREAM_CHUNK_BYTES as u64);
                buf.resize(chunk as usize, 0);
                self.read_exact_at(start, &mut buf)?;
                write_file_all_at(file, start, &buf)?;
                start += chunk;
                bytes_written += chunk;
                on_progress(SaveProgress {
                    bytes_written,
                    total_bytes,
                });
            }
        }
        Ok(())
    }

    /// Streams the full document to a new path atomically via a temporary sibling file
    /// and rebinds the document to `dest`.
    ///
    /// Fails like [`DocumentSnapshot::write_atomic_to_path`]: in particular, the edits of a
    /// document whose own file has grown since it was opened ([`ExternalChange::Appended`])
    /// can be saved to another file, but not to that file, under any name.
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

    /// Rebinds the document to `path` after a background streaming save of the snapshot
    /// taken at `saved_epoch` (its [`Document::edit_epoch`]) completes.
    ///
    /// Returns `Ok(true)` if the document was rebound cleanly, or `Ok(false)` if the document
    /// changed after the snapshot was taken (any edit, undo, redo, revert or other save).
    /// In that case newer in-memory edits are preserved, and if `path` is the document's
    /// own file, which now holds the older snapshot, the document stays dirty until it is
    /// saved again (that replacement of its own path is not reported as an external change,
    /// unless the document is then reverted with [`Document::revert_in_memory`]).
    pub fn finalize_saved_file(
        &mut self,
        path: PathBuf,
        saved_epoch: u64,
    ) -> Result<bool, CoreError> {
        if self.edit_epoch != saved_epoch {
            if self.path() == Some(path.as_path()) {
                self.disk_out_of_sync = true;
                self.acknowledge_external_modification();
            }
            return Ok(false);
        }
        self.rebind_saved_file(path)?;
        self.read_only = false;
        Ok(true)
    }

    /// Checks if the backing file changed externally on disk (both via open fd and path metadata).
    pub fn check_external_modification(&self) -> Result<bool, CoreError> {
        Ok(self.external_change()? != ExternalChange::None)
    }

    /// Reports how the backing file changed on disk: whether the open file itself was
    /// modified in place since it was opened, saved or rebased (reported until the document
    /// is reloaded or [rebased](Document::rebase_onto_modified_file)), or else whether the
    /// path changed since it was opened, saved or last
    /// [acknowledged](Document::acknowledge_external_modification).
    ///
    /// Detection compares lengths, modification times and (on Unix) inode numbers. A rewrite
    /// in place that keeps both the length and the modification time is detected on Unix
    /// only if it leaves a page the document has cached stale (by its status-change time,
    /// which then changes, and a comparison of the cached pages); bytes not cached yet are
    /// then read from the file as it is now.
    ///
    /// A file that grew is reported as [`ExternalChange::Appended`] if the pages the document
    /// has cached from it still match it, and no earlier check found it shorter than it was
    /// when it was opened or with a stale cached page: a log that is rotated by truncating it
    /// and then written past its old length was rewritten, and stays
    /// [`ExternalChange::FileModified`] until the document is reloaded or rebased. The
    /// compared pages stay cached, so later checks compare them again.
    pub fn external_change(&self) -> Result<ExternalChange, CoreError> {
        let Backing::File { file, path, .. } = &self.backing else {
            return Ok(ExternalChange::None);
        };
        if let Some(actual_len) = file.changed_len()? {
            if file.only_grew(actual_len)? {
                return Ok(ExternalChange::Appended);
            }
            return Ok(ExternalChange::FileModified {
                same_len: actual_len == file.len(),
            });
        }
        match &self.disk_fingerprint {
            Some(baseline) if baseline.path_changed(path)? => Ok(ExternalChange::PathChanged),
            _ => Ok(ExternalChange::None),
        }
    }

    /// Accepts the current state of the document's path, so a replaced or deleted path is
    /// no longer reported until it changes again. The buffer keeps reading from the open
    /// file, and the next save writes all of it to the path.
    ///
    /// This does not accept an in-place modification of the open file itself
    /// ([`ExternalChange::FileModified`]); see [`Document::rebase_onto_modified_file`].
    pub fn acknowledge_external_modification(&mut self) {
        if let Backing::File { path, .. } = &self.backing {
            self.disk_fingerprint = Some(ExternalBaseline::capture(path));
        }
    }

    /// Accepts an in-place modification of the open file
    /// ([`ExternalChange::FileModified`]) while keeping the edits: cached pages are dropped
    /// and unedited bytes are read from the file as it is now.
    ///
    /// Fails with [`CoreError::ExternalModification`] if the file's length changed, since
    /// the edits are positioned against the old contents; reload the file instead.
    pub fn rebase_onto_modified_file(&mut self) -> Result<(), CoreError> {
        let Backing::File { file, path, target } = &self.backing else {
            return Err(CoreError::NoBackingFile);
        };
        let fresh = file.reopen_uncached()?;
        if fresh.len() != file.len() {
            return Err(CoreError::ExternalModification {
                expected_len: file.len(),
                actual_len: fresh.len(),
            });
        }
        let (path, target) = (path.clone(), target.clone());
        // Keep reporting a replaced path; only re-baseline a path that names this file.
        if path_names_open_file(&fresh, &path).unwrap_or(false) {
            self.disk_fingerprint = Some(ExternalBaseline::capture(&path));
        }
        self.backing = Backing::File {
            file: Arc::new(fresh),
            path,
            target,
        };
        self.edit_epoch = next_edit_epoch();
        self.original_epoch = next_edit_epoch();
        Ok(())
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
            pieces: self.piece_table.pieces().clone(),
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
        self.edit_epoch = next_edit_epoch();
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
        // A save to the document's own path went to its own file, wherever the path leads
        // now; reopen that file rather than resolving the path again.
        let saved_file = match &self.backing {
            Backing::File {
                path: own_path,
                target,
                ..
            } if *own_path == path => target.clone(),
            _ => path.clone(),
        };
        let max_pages = (self.page_cache_bytes / DEFAULT_PAGE_SIZE as usize).max(1);
        let (paged, target) = open_backing_file(&saved_file, max_pages)?;
        let len = paged.len();
        // Captured from the saved file, so a path that no longer leads to it is reported.
        let disk_fingerprint = Some(ExternalBaseline::capture(&target));
        self.backing = Backing::File {
            file: Arc::new(paged),
            path,
            target,
        };
        self.piece_table = PieceTable::new(len);
        self.undo_stack.clear();
        self.redo_stack.clear();
        self.saved_revision = self.revision;
        self.disk_out_of_sync = false;
        self.edit_epoch = next_edit_epoch();
        self.original_epoch = next_edit_epoch();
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

    fn verify_consistent(&self) -> Result<(), CoreError> {
        verify_reads_consistent(&self.backing, self.piece_table.pieces())
    }

    fn verify_unmodified(&self) -> Result<(), CoreError> {
        self.backing.verify_unmodified()
    }
}

/// Splits `source` into fixed-size chunk files (`{prefix}.part001`, ...) inside `out_dir`.
///
/// Fails with [`CoreError::ExternalModification`] before a part is moved into place if the
/// source could mix contents of its file from before and after the file was modified on disk
/// ([`ByteSource::verify_consistent`]); parts written before then are kept.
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
    source.verify_consistent()?;
    #[cfg(unix)]
    {
        let mut links_left = MAX_LINKS;
        check_output_dir(out_dir, &mut links_left)?;
    }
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
        let out = AtomicFile::create(&dest, NewFileMode::Shared)?;
        write_source_range_atomic(
            source,
            start,
            part_len,
            out,
            cancel,
            |p| {
                on_progress(SaveProgress {
                    bytes_written: written_total + p.bytes_written,
                    total_bytes,
                });
            },
            &|| source.verify_consistent(),
        )?;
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

    let mut out = AtomicFile::create(dest, NewFileMode::Shared)?;
    let mut written_total = 0u64;

    {
        let mut writer = BufWriter::with_capacity(STREAM_CHUNK_BYTES, out.as_file_mut());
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
    out.commit()?;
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

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    #[test]
    fn the_process_user_owns_the_files_the_process_creates() {
        use std::os::unix::fs::MetadataExt;
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("created");
        std::fs::write(&file, b"").unwrap();
        let owner = std::fs::metadata(&file).unwrap().uid();
        assert_eq!(super::process_user().unwrap(), owner);
    }
}
