use std::fs::File;
use std::num::NonZeroUsize;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use lru::LruCache;

use crate::{ByteSource, CoreError};

/// Default read page size: 64 KiB.
pub const DEFAULT_PAGE_SIZE: u64 = 64 * 1024;

/// Default number of cached pages (256 * 64 KiB = 16 MiB).
pub const DEFAULT_CACHE_PAGES: usize = 256;

/// Stateless, 64-bit paged file reader backed by an LRU page cache.
///
/// Opens files without mapping virtual address space (`mmap`), making multi-gigabyte
/// files (such as 50 GB disk images) instant to open and safe against `SIGBUS`.
#[derive(Debug)]
pub struct PagedFile {
    file: File,
    len: u64,
    modified: Option<SystemTime>,
    page_size: u64,
    cache: Mutex<LruCache<u64, Arc<[u8]>>>,
}

impl PagedFile {
    /// Opens `path` with [`DEFAULT_PAGE_SIZE`] and [`DEFAULT_CACHE_PAGES`].
    pub fn open(path: impl AsRef<Path>) -> Result<Self, CoreError> {
        Self::open_with_config(path, DEFAULT_PAGE_SIZE, DEFAULT_CACHE_PAGES)
    }

    /// Opens `path` with explicit page size and cache page capacity.
    pub fn open_with_config(
        path: impl AsRef<Path>,
        page_size: u64,
        max_pages: usize,
    ) -> Result<Self, CoreError> {
        assert!(page_size > 0, "page_size must be positive");
        let file = File::open(path.as_ref())?;
        let meta = file.metadata()?;
        let len = meta.len();
        let modified = meta.modified().ok();
        let cap = NonZeroUsize::new(max_pages.max(1)).expect("non-zero cache capacity");

        Ok(Self {
            file,
            len,
            modified,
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

    /// Drops cached pages intersecting `[offset, offset + len)`.
    pub fn invalidate_range(&self, offset: u64, len: u64) {
        if len == 0 {
            return;
        }
        let first_page = offset / self.page_size;
        let last_byte = offset.saturating_add(len - 1);
        let last_page = last_byte / self.page_size;
        let mut cache = self.cache.lock().expect("paged file cache poisoned");
        for page_idx in first_page..=last_page {
            cache.pop(&page_idx);
        }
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
    /// since it was opened.
    pub fn check_external_modification(&self) -> Result<bool, CoreError> {
        let meta = self.file.metadata()?;
        let len_changed = meta.len() != self.len;
        let mtime_changed = match (self.modified, meta.modified().ok()) {
            (Some(a), Some(b)) => a != b,
            _ => false,
        };
        Ok(len_changed || mtime_changed)
    }

    /// Returns an error if the backing file length no longer matches what was opened.
    pub(crate) fn verify_length_unchanged(&self) -> Result<(), CoreError> {
        let actual_len = self.file.metadata()?.len();
        if actual_len != self.len {
            return Err(CoreError::ExternalModification {
                expected_len: self.len,
                actual_len,
            });
        }
        Ok(())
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
