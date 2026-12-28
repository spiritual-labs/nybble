#![forbid(unsafe_code)]
#![warn(clippy::all)]

//! Core data engine for the Nybble hex editor.
//!
//! Provides a 64-bit [`ByteSource`] abstraction, a 64 KiB LRU [`PagedFile`] reader,
//! an append-only [`PieceTable`] with `O(1)` snapshots, [`Document`] editing with
//! unlimited undo/redo and atomic/in-place saving, SIMD streaming search,
//! live [`DataInspector`] decoding, and byte copy formatters.

pub mod copy;
pub mod diff;
pub mod document;
pub mod error;
pub mod inspector;
pub mod paged_file;
pub mod patch;
pub mod piece_table;
pub mod regex;
pub mod search;
pub mod stats;
pub mod transform;

use std::sync::Arc;

pub use copy::{
    CopyFormat, HexDumpOptions, decode_base64, format_bytes, format_bytes_at, format_hex_dump,
    parse_intel_hex, parse_smart_paste, parse_srecord, write_hex_dump, write_hex_dump_cancellable,
};
pub use diff::{DiffHunk, DiffKind, DiffMode, DiffOptions, DiffProgress, DiffResult, diff_sources};
pub use document::{
    Document, DocumentSnapshot, EditMode, SaveProgress, SaveStrategy, concatenate_files,
    persist_temp_file, split_file_chunks,
};
pub use error::CoreError;
pub use inspector::{DataInspector, Endianness, InspectorField, InspectorValues};
pub use paged_file::{DEFAULT_CACHE_PAGES, DEFAULT_PAGE_SIZE, PagedFile};
pub use patch::{
    MAX_EXPORT_PATCH_PAYLOAD_BYTES, MAX_PATCH_OUTPUT_BYTES, PatchFormat, apply_patch,
    apply_patch_auto, crc32_bytes, crc32_source, export_patch, export_patch_from_diff,
};
pub use piece_table::{BufferKind, Piece, PieceList, PieceTable, PieceTableSnapshot};
pub use regex::{CompiledRegex, MAX_REGEX_MATCH_BYTES, MAX_REGEX_REPEAT, MAX_REGEX_STATES};
pub use search::{
    ExtractedString, MaskedByte, MatchRuns, SearchMatch, SearchProgress, SearchQuery,
    StringEncoding, StringExtractOptions, TypedSearchKind, extract_strings, for_each_match,
    parse_hex_pattern, parse_hex_wildcard_pattern, parse_typed_search_bytes, search_all,
    search_all_matches, search_next, search_next_match, search_prev, search_prev_match,
};
pub use stats::{
    Adler32, Blake3, ByteStats, CrcParams, CustomCrc, Md5, MinimapBucket, Sha1, Sha256, Sha512,
    adler32_bytes, blake3_bytes, compute_custom_crc, compute_minimap_profile,
    compute_selection_stats, format_hex_lower, format_sha256_hex, md5_bytes, sha1_bytes,
    sha256_bytes, sha512_bytes,
};
pub use transform::{
    ByteTransform, FillPattern, MAX_TRANSFORM_BYTES, apply_transform_in_place, generate_fill_bytes,
};

/// Random-access, thread-safe 64-bit byte source.
pub trait ByteSource: Send + Sync {
    /// Total length in bytes.
    fn len(&self) -> u64;

    /// Returns `true` if the byte source has zero length.
    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Reads up to `buf.len()` bytes starting at `offset`.
    ///
    /// Returns the number of bytes actually read (which may be less than `buf.len()`
    /// only when `offset + buf.len()` reaches or exceeds [`ByteSource::len`], or `0`
    /// if `offset >= self.len()`).
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError>;

    /// Reads like [`ByteSource::read_at`], for readers that go on until there are no more bytes.
    ///
    /// Fails with [`CoreError::ExternalModification`] if bytes are missing because the file was
    /// cut short since it was opened: what such a reader finds would look complete without them.
    /// Without an error, fewer bytes than [`ByteSource::len`] promises are all there are, as for
    /// files in `/sys` (see [`ByteSource::verify_unmodified`]).
    fn read_chunk(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        let read = self.read_at(offset, buf)?;
        if read < buf.len() && offset.saturating_add(read as u64) < self.len() {
            self.verify_unmodified()?;
        }
        Ok(read)
    }

    /// Reads exactly `buf.len()` bytes starting at `offset`, or returns [`CoreError::OutOfBounds`].
    fn read_exact_at(&self, offset: u64, buf: &mut [u8]) -> Result<(), CoreError> {
        let total = self.len();
        let end = offset
            .checked_add(buf.len() as u64)
            .ok_or(CoreError::OutOfBounds { offset, len: total })?;
        if end > total {
            return Err(CoreError::OutOfBounds { offset, len: total });
        }
        let read = self.read_at(offset, buf)?;
        if read != buf.len() {
            return Err(CoreError::OutOfBounds { offset, len: total });
        }
        Ok(())
    }

    /// Reads up to `max_len` bytes starting at `offset` into a `Vec<u8>`.
    fn read_vec(&self, offset: u64, max_len: usize) -> Result<Vec<u8>, CoreError> {
        let total = self.len();
        if offset >= total || max_len == 0 {
            return Ok(Vec::new());
        }
        let avail = (total - offset).min(max_len as u64) as usize;
        let mut buf = vec![0u8; avail];
        let n = self.read_at(offset, &mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }

    /// Fails with [`CoreError::ExternalModification`] if bytes read from this source could
    /// mix contents of a file from before and after it was modified on disk: a [`Document`],
    /// [`DocumentSnapshot`] or [`PagedFile`] whose file was rewritten while pages read earlier
    /// are still cached, or whose edits were made against contents that changed since other
    /// than by growing (bytes appended to a file are never read).
    /// Writers that stream a source to a file call it before streaming and again before
    /// committing the output. Sources that hold their bytes in memory never fail.
    fn verify_consistent(&self) -> Result<(), CoreError> {
        Ok(())
    }

    /// Fails with [`CoreError::ExternalModification`] if a file this source reads was modified
    /// on disk in any way since it was opened or saved. Tells why [`ByteSource::read_at`]
    /// returned fewer bytes than [`ByteSource::len`] promises: the file was cut short since then,
    /// or, if this succeeds, the system reports too large a size for it, as for files in `/sys`.
    fn verify_unmodified(&self) -> Result<(), CoreError> {
        Ok(())
    }
}

/// Shared immutable byte buffer implementing [`ByteSource`].
#[derive(Debug, Clone)]
pub struct SliceSource(Arc<[u8]>);

impl SliceSource {
    /// Creates a [`SliceSource`] from any buffer convertible into `Arc<[u8]>`.
    pub fn new(bytes: impl Into<Arc<[u8]>>) -> Self {
        Self(bytes.into())
    }

    /// Returns the underlying slice.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for SliceSource {
    fn from(value: Vec<u8>) -> Self {
        Self(Arc::from(value))
    }
}

impl From<&[u8]> for SliceSource {
    fn from(value: &[u8]) -> Self {
        Self(Arc::from(value))
    }
}

impl ByteSource for SliceSource {
    fn len(&self) -> u64 {
        <[u8]>::len(&self.0) as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        self.0.as_ref().read_at(offset, buf)
    }
}

impl ByteSource for [u8] {
    fn len(&self) -> u64 {
        <[u8]>::len(self) as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        let total = self.len() as u64;
        if offset >= total || buf.is_empty() {
            return Ok(0);
        }
        let start = offset as usize;
        let count = buf.len().min(self.len() - start);
        buf[..count].copy_from_slice(&self[start..start + count]);
        Ok(count)
    }
}

impl ByteSource for Vec<u8> {
    fn len(&self) -> u64 {
        Vec::len(self) as u64
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        self.as_slice().read_at(offset, buf)
    }
}

impl<T: ByteSource + ?Sized> ByteSource for Arc<T> {
    fn len(&self) -> u64 {
        (**self).len()
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
        (**self).read_at(offset, buf)
    }

    fn verify_consistent(&self) -> Result<(), CoreError> {
        (**self).verify_consistent()
    }

    fn verify_unmodified(&self) -> Result<(), CoreError> {
        (**self).verify_unmodified()
    }
}
