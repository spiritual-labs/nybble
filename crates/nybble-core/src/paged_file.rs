use std::fs::File;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use lru::LruCache;

use crate::{ByteSource, CoreError};

/// Default read page size: 64 KiB.
pub const DEFAULT_PAGE_SIZE: u64 = 64 * 1024;

/// Default number of cached pages (256 * 64 KiB = 16 MiB).
pub const DEFAULT_CACHE_PAGES: usize = 256;

/// Bytes that [`PagedFile::read_into_memory`] compares with the file at a time.
const COMPARE_CHUNK_BYTES: usize = 1024 * 1024;

/// Stateless, 64-bit paged file reader backed by an LRU page cache.
///
/// Opens files without mapping virtual address space (`mmap`), making multi-gigabyte
/// files (such as 50 GB disk images) instant to open and safe against `SIGBUS`.
#[derive(Debug)]
pub struct PagedFile {
    file: File,
    len: u64,
    modified: Option<SystemTime>,
    /// On Unix, the file's status-change time when it was opened or when the cached pages
    /// were last found to match the file, or `None` once a cached page was found stale.
    #[cfg(unix)]
    checked_ctime: Mutex<Option<(i64, i64)>>,
    /// Set once the file was found shorter than it was when it was opened, or with a cached
    /// page that no longer matches it: the file was then rewritten, not only appended to, and
    /// is no longer taken for a file that only grew, even once it is longer again.
    rewritten: AtomicBool,
    page_size: u64,
    cache: Mutex<LruCache<u64, Arc<[u8]>>>,
}

impl PagedFile {
    /// Opens `path` with [`DEFAULT_PAGE_SIZE`] and [`DEFAULT_CACHE_PAGES`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        Self::open_with_config(path, DEFAULT_PAGE_SIZE, DEFAULT_CACHE_PAGES)
    }

    /// Opens `path` with explicit page size and cache page capacity.
    ///
    /// Fails for anything but a regular file: a pipe or a device has no length to page through,
    /// so its contents would silently read as empty.
    pub fn open_with_config(
        path: impl AsRef<Path>,
        page_size: u64,
        max_pages: usize,
    ) -> Result<Self, CoreError> {
        assert!(page_size > 0, "page_size must be positive");
        let path = path.as_ref();
        // Checked before opening it too, which for a FIFO would wait until something writes to it.
        if !std::fs::metadata(path)?.is_file() {
            return Err(not_a_regular_file(path).into());
        }
        let file = File::open(path)?;
        let meta = file.metadata()?;
        if !meta.is_file() {
            return Err(not_a_regular_file(path).into());
        }
        let len = meta.len();
        let modified = meta.modified().ok();
        let cap = NonZeroUsize::new(max_pages.max(1)).expect("non-zero cache capacity");

        Ok(Self {
            file,
            len,
            modified,
            #[cfg(unix)]
            checked_ctime: Mutex::new(Some(ctime_of(&meta))),
            rewritten: AtomicBool::new(false),
            page_size,
            cache: Mutex::new(LruCache::new(cap)),
        })
    }

    /// Returns the configured page size in bytes.
    pub fn page_size(&self) -> u64 {
        self.page_size
    }

    /// Returns the number of pages currently cached.
    pub fn cached_page_count(&self) -> usize {
        self.cache.lock().expect("paged file cache poisoned").len()
    }

    /// Returns the configured maximum number of cached pages.
    pub fn cache_capacity_pages(&self) -> usize {
        self.cache
            .lock()
            .expect("paged file cache poisoned")
            .cap()
            .get()
    }

    /// Returns approximate heap bytes currently occupied by cached file pages.
    pub fn cached_bytes(&self) -> usize {
        self.cached_page_count()
            .saturating_mul(self.page_size as usize)
    }

    /// Resizes the LRU page cache capacity, immediately evicting oldest pages if shrinking.
    pub fn resize_cache(&self, max_pages: usize) {
        let cap = NonZeroUsize::new(max_pages.max(1)).expect("non-zero cache capacity");
        self.cache
            .lock()
            .expect("paged file cache poisoned")
            .resize(cap);
    }

    /// Clears all cached pages.
    pub fn clear_cache(&self) {
        self.cache
            .lock()
            .expect("paged file cache poisoned")
            .clear();
    }

    pub(crate) fn metadata(&self) -> std::io::Result<std::fs::Metadata> {
        self.file.metadata()
    }

    /// Checks whether the underlying file's length or modification timestamp changed
    /// since it was opened, or (on Unix) whether it was rewritten in a way that kept both,
    /// leaving a cached page stale.
    pub fn check_external_modification(&self) -> Result<bool, CoreError> {
        Ok(self.changed_len()?.is_some())
    }

    /// Returns the open file's current length if its length or modification timestamp
    /// changed since it was opened, or if it was rewritten in a way that kept both (see
    /// [`PagedFile::rewritten_keeping_mtime`]), or `None` otherwise.
    pub(crate) fn changed_len(&self) -> Result<Option<u64>, CoreError> {
        let meta = self.file.metadata()?;
        if meta.len() < self.len {
            // Bytes this reader reads were cut off, so whatever the file holds there later was
            // written since (as when a log is rotated by truncating it).
            self.rewritten.store(true, Ordering::Relaxed);
        }
        let len_changed = meta.len() != self.len;
        let mtime_changed = match (self.modified, meta.modified().ok()) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        let changed = len_changed || mtime_changed || self.rewritten_keeping_mtime(&meta)?;
        Ok(changed.then_some(meta.len()))
    }

    /// Returns `true` if the file was rewritten in place by a tool that kept its length and
    /// restored its modification time (`rsync --inplace -t`, `touch -r`), as far as that can
    /// matter to this reader: its status-change time changed since it was last checked, and
    /// a cached page no longer matches the file. Changes of permissions, owner or links,
    /// including a rename over the file's path, change the status-change time too but leave
    /// the cached pages matching. Once a stale page is found, the file stays modified.
    ///
    /// Always `false` where the status-change time is not available (outside Unix).
    #[cfg(unix)]
    fn rewritten_keeping_mtime(&self, meta: &std::fs::Metadata) -> Result<bool, CoreError> {
        let ctime = ctime_of(meta);
        let mut checked = self
            .checked_ctime
            .lock()
            .expect("paged file ctime poisoned");
        match *checked {
            None => Ok(true),
            Some(checked_ctime) if checked_ctime == ctime => Ok(false),
            Some(_) => {
                let current = self.current_cached_pages()?.is_some();
                *checked = current.then_some(ctime);
                Ok(!current)
            }
        }
    }

    #[cfg(not(unix))]
    fn rewritten_keeping_mtime(&self, _meta: &std::fs::Metadata) -> Result<bool, CoreError> {
        Ok(false)
    }

    /// Returns [`CoreError::ExternalModification`] if the open file's length or modification
    /// timestamp changed since it was opened, or it was rewritten in a way that kept both
    /// but left a cached page stale: bytes read through this reader can then mix old and new
    /// contents.
    pub(crate) fn verify_unchanged(&self) -> Result<(), CoreError> {
        match self.changed_len()? {
            Some(actual_len) => Err(CoreError::ExternalModification {
                expected_len: self.len,
                actual_len,
            }),
            None => Ok(()),
        }
    }

    /// Like [`PagedFile::verify_unchanged`], but accepts a modified file as long as every
    /// cached page still holds the bytes the file has at its offset now. Bytes read through
    /// this reader then all come from the file as it is now (within the length it had when it
    /// was opened), as when a file that is only appended to is read; a stale page, left by a
    /// rewrite in place, still fails.
    ///
    /// For readers that take every byte from the file at its own offset (an unedited
    /// document); edits are positioned against the old contents and need
    /// [`PagedFile::verify_unchanged`].
    ///
    /// Pages found current are dropped from the cache, so a later call (once per part of a
    /// split, say) only rereads pages loaded since. That suits a reader that takes every byte
    /// from the file as it is now; [`PagedFile::verify_unchanged_or_grown`] keeps them.
    pub(crate) fn verify_cached_pages_current(&self) -> Result<(), CoreError> {
        match self.changed_len()? {
            Some(actual_len) if !self.drop_cached_pages_if_current()? => {
                Err(CoreError::ExternalModification {
                    expected_len: self.len,
                    actual_len,
                })
            }
            _ => Ok(()),
        }
    }

    /// Like [`PagedFile::verify_unchanged`], but also accepts a file that only grew, as a log
    /// or a capture that is appended to does (see [`PagedFile::only_grew`]).
    ///
    /// For readers whose bytes are positioned against the contents the file had when it was
    /// opened, such as an edited document's: this reader stops at the length the file had
    /// then, so bytes appended since are never read, while bytes not cached are read from the
    /// file as it is now. A file that shrank, or whose cached pages are stale, still fails,
    /// and so does one that was found so by any earlier check, even once it is longer again.
    /// Unlike [`PagedFile::verify_cached_pages_current`], this keeps the compared pages cached,
    /// so every check compares them all again (as many as the cache holds): a log that is
    /// rotated by truncating it after one check, and written past its old length before
    /// anything is read again, is still found rewritten by its stale pages.
    pub(crate) fn verify_unchanged_or_grown(&self) -> Result<(), CoreError> {
        match self.changed_len()? {
            Some(actual_len) if !self.only_grew(actual_len)? => {
                Err(CoreError::ExternalModification {
                    expected_len: self.len,
                    actual_len,
                })
            }
            _ => Ok(()),
        }
    }

    /// Returns `true` if the file, now `actual_len` bytes long, only grew since it was opened,
    /// as far as this reader can tell: it is longer than it was then, every cached page still
    /// holds the bytes the file has at its offset now, and no earlier check found it shorter
    /// than it was then or with a stale cached page (a log rotated by truncating it, and
    /// written past its old length since, was rewritten). The cache is kept, so a later check
    /// compares the same pages again.
    pub(crate) fn only_grew(&self, actual_len: u64) -> Result<bool, CoreError> {
        Ok(self.may_only_have_grown(actual_len) && self.current_cached_pages()?.is_some())
    }

    /// Returns `true` if the file, now `actual_len` bytes long, is longer than it was when it
    /// was opened and was never found rewritten since.
    fn may_only_have_grown(&self, actual_len: u64) -> bool {
        actual_len > self.len && !self.rewritten.load(Ordering::Relaxed)
    }

    /// Compares every cached page with the bytes the file has at its offset now, up to the
    /// length the file had when it was opened. Returns `false`, keeping the cache, if any
    /// page differs; otherwise drops the compared pages and returns `true`.
    fn drop_cached_pages_if_current(&self) -> Result<bool, CoreError> {
        let Some(pages) = self.current_cached_pages()? else {
            return Ok(false);
        };
        let mut cache = self.cache.lock().expect("paged file cache poisoned");
        for page_idx in &pages {
            cache.pop(page_idx);
        }
        Ok(true)
    }

    /// Compares every cached page with the bytes the file has at its offset now, up to the
    /// length the file had when it was opened. Returns the indexes of the compared pages if
    /// they all match, or `None`, marking the file as rewritten, if one differs.
    fn current_cached_pages(&self) -> Result<Option<Vec<u64>>, CoreError> {
        let pages: Vec<(u64, Arc<[u8]>)> = self
            .cache
            .lock()
            .expect("paged file cache poisoned")
            .iter()
            .map(|(&page_idx, page)| (page_idx, Arc::clone(page)))
            .collect();
        let mut current = Vec::new();
        for (page_idx, page) in &pages {
            // Cached pages were loaded from this offset, below `self.len`.
            let page_offset = page_idx * self.page_size;
            let expected = (self.len.saturating_sub(page_offset)).min(self.page_size) as usize;
            current.resize(expected, 0);
            let read = read_file_exact_at(&self.file, page_offset, &mut current)?;
            if current[..read] != **page {
                self.rewritten.store(true, Ordering::Relaxed);
                return Ok(None);
            }
        }
        Ok(Some(
            pages.into_iter().map(|(page_idx, _)| page_idx).collect(),
        ))
    }

    /// Reads the whole file, as long as it was when it was opened, into memory without going
    /// through the page cache.
    ///
    /// Fails with [`CoreError::ExternalModification`] if the file was changed since it was
    /// opened, except that it may have grown, as a log does all the time: then the bytes that were
    /// read must still be there when they are compared with the file once more, and the cached
    /// pages must match it too (see [`PagedFile::only_grew`]).
    pub(crate) fn read_into_memory(&self) -> Result<Arc<[u8]>, CoreError> {
        let len = usize::try_from(self.len).map_err(std::io::Error::other)?;
        let mut bytes: Arc<[u8]> = std::iter::repeat_n(0, len).collect();
        let buf = Arc::get_mut(&mut bytes).expect("not shared yet");
        if read_file_exact_at(&self.file, 0, buf)? < len {
            self.verify_unchanged()?;
            return Err(std::io::Error::from(std::io::ErrorKind::UnexpectedEof).into());
        }
        match self.changed_len()? {
            Some(actual_len) if !(self.only_grew(actual_len)? && self.still_holds(&bytes)?) => {
                Err(CoreError::ExternalModification {
                    expected_len: self.len,
                    actual_len,
                })
            }
            _ => Ok(bytes),
        }
    }

    /// Returns `true` if the file starts with `bytes` now.
    fn still_holds(&self, bytes: &[u8]) -> Result<bool, CoreError> {
        let mut current = vec![0; COMPARE_CHUNK_BYTES.min(bytes.len())];
        for (index, expected) in bytes.chunks(COMPARE_CHUNK_BYTES).enumerate() {
            let current = &mut current[..expected.len()];
            let offset = (index * COMPARE_CHUNK_BYTES) as u64;
            let read = read_file_exact_at(&self.file, offset, current)?;
            if current[..read] != *expected {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Returns a reader over the same open file with an empty page cache of the same
    /// capacity, whose length and modification timestamp are taken from the file as it is
    /// now.
    pub(crate) fn reopen_uncached(&self) -> Result<Self, CoreError> {
        let file = self.file.try_clone()?;
        let meta = file.metadata()?;
        let cap = NonZeroUsize::new(self.cache_capacity_pages().max(1)).expect("non-zero");
        Ok(Self {
            file,
            len: meta.len(),
            modified: meta.modified().ok(),
            #[cfg(unix)]
            checked_ctime: Mutex::new(Some(ctime_of(&meta))),
            rewritten: AtomicBool::new(false),
            page_size: self.page_size,
            cache: Mutex::new(LruCache::new(cap)),
        })
    }

    fn load_page(&self, page_idx: u64) -> Result<Arc<[u8]>, CoreError> {
        {
            let mut cache = self.cache.lock().expect("paged file cache poisoned");
            if let Some(page) = cache.get(&page_idx) {
                return Ok(Arc::clone(page));
            }
        }

        let page_offset = page_idx
            .checked_mul(self.page_size)
            .ok_or(CoreError::OutOfBounds {
                offset: u64::MAX,
                len: self.len,
            })?;
        if page_offset >= self.len {
            return Ok(Arc::from([]));
        }

        let expected = (self.len - page_offset).min(self.page_size) as usize;
        let mut raw = vec![0u8; expected];
        let read = read_file_exact_at(&self.file, page_offset, &mut raw)?;
        raw.truncate(read);
        let page: Arc<[u8]> = Arc::from(raw);

        let mut cache = self.cache.lock().expect("paged file cache poisoned");
        cache.put(page_idx, Arc::clone(&page));
        Ok(page)
    }
}

impl ByteSource for PagedFile {
    fn len(&self) -> u64 {
        self.len
    }

    fn verify_consistent(&self) -> Result<(), CoreError> {
        self.verify_cached_pages_current()
    }

    fn verify_unmodified(&self) -> Result<(), CoreError> {
        self.verify_unchanged()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        if offset >= self.len || buf.is_empty() {
            return Ok(0);
        }

        let total_to_read = (self.len - offset).min(buf.len() as u64) as usize;
        let mut written = 0usize;

        while written < total_to_read {
            let cur_pos = offset + written as u64;
            let page_idx = cur_pos / self.page_size;
            let in_page = (cur_pos % self.page_size) as usize;

            let page = self.load_page(page_idx)?;
            let page_bytes: &[u8] = &page;
            if in_page >= page_bytes.len() {
                break;
            }
            let copy_len = (total_to_read - written).min(page_bytes.len() - in_page);
            buf[written..written + copy_len]
                .copy_from_slice(&page_bytes[in_page..in_page + copy_len]);
            written += copy_len;
        }

        Ok(written)
    }
}

pub(crate) fn not_a_regular_file(path: &Path) -> std::io::Error {
    std::io::Error::other(format!("{} is not a regular file", path.display()))
}

/// Returns the status-change time (`st_ctime`) in `meta`, which, unlike the modification
/// time, tools cannot set back to an earlier value.
#[cfg(unix)]
fn ctime_of(meta: &std::fs::Metadata) -> (i64, i64) {
    use std::os::unix::fs::MetadataExt;
    (meta.ctime(), meta.ctime_nsec())
}

#[cfg(unix)]
pub(crate) fn read_file_exact_at(
    file: &File,
    mut offset: u64,
    mut buf: &mut [u8],
) -> std::io::Result<usize> {
    use std::os::unix::fs::FileExt;

    let mut total = 0usize;
    while !buf.is_empty() {
        match file.read_at(buf, offset) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                offset += n as u64;
                buf = &mut buf[n..];
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

#[cfg(windows)]
pub(crate) fn read_file_exact_at(
    file: &File,
    mut offset: u64,
    mut buf: &mut [u8],
) -> std::io::Result<usize> {
    use std::os::windows::fs::FileExt;

    let mut total = 0usize;
    while !buf.is_empty() {
        match file.seek_read(buf, offset) {
            Ok(0) => break,
            Ok(n) => {
                total += n;
                offset += n as u64;
                buf = &mut buf[n..];
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(total)
}

#[cfg(unix)]
pub(crate) fn write_file_all_at(
    file: &File,
    mut offset: u64,
    mut data: &[u8],
) -> std::io::Result<()> {
    use std::os::unix::fs::FileExt;

    while !data.is_empty() {
        match file.write_at(data, offset) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer at offset",
                ));
            }
            Ok(n) => {
                offset += n as u64;
                data = &data[n..];
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn write_file_all_at(
    file: &File,
    mut offset: u64,
    mut data: &[u8],
) -> std::io::Result<()> {
    use std::os::windows::fs::FileExt;

    while !data.is_empty() {
        match file.seek_write(data, offset) {
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::WriteZero,
                    "failed to write whole buffer at offset",
                ));
            }
            Ok(n) => {
                offset += n as u64;
                data = &data[n..];
            }
            Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_copy_of_a_growing_file_is_found_out_of_date_anywhere() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("growing.log");
        let copy = vec![7; 2 * COMPARE_CHUNK_BYTES + 100];
        for changed in [
            None,
            Some(0),
            Some(COMPARE_CHUNK_BYTES),
            Some(copy.len() - 1),
        ] {
            let mut contents = [copy.as_slice(), b"appended"].concat();
            if let Some(at) = changed {
                contents[at] = 0;
            }
            std::fs::write(&path, contents).unwrap();
            let file = PagedFile::open(&path).unwrap();
            assert_eq!(file.still_holds(&copy).unwrap(), changed.is_none());
        }
        std::fs::write(&path, &copy[1..]).unwrap();
        assert!(!PagedFile::open(&path).unwrap().still_holds(&copy).unwrap());
    }
}
