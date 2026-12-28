use thiserror::Error;

/// Errors returned by `nybble-core` operations.
#[derive(Debug, Error)]
pub enum CoreError {
    /// Underlying filesystem or OS I/O failure.
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    /// Read, insert, delete, or overwrite targeted an invalid offset or range.
    #[error("offset {offset} out of bounds for length {len}")]
    OutOfBounds {
        /// Requested byte offset.
        offset: u64,
        /// Current document or source length.
        len: u64,
    },

    /// Attempted to mutate a read-only document.
    #[error("document is opened in read-only mode")]
    ReadOnly,

    /// Backing file changed externally while open.
    ///
    /// Not only saves fail with it: hashes, searches, comparisons and exports do too if bytes
    /// they need are missing because the file was cut short, see
    /// [`ByteSource::read_chunk`](crate::ByteSource::read_chunk).
    #[error("{}", external_modification_message(*.expected_len, *.actual_len))]
    ExternalModification {
        /// File length when opened or last saved.
        expected_len: u64,
        /// Current file length observed on disk.
        actual_len: u64,
    },

    /// User-supplied hex search string was empty or malformed.
    #[error("invalid hex pattern: {0}")]
    InvalidHexPattern(String),

    /// User-supplied regular expression was empty, malformed, or exceeded complexity bounds.
    #[error("invalid regex pattern: {0}")]
    InvalidRegexPattern(String),

    /// User-supplied data inspector value could not be encoded for the selected type.
    #[error("invalid inspector value: {0}")]
    InvalidInspectorValue(String),

    /// In-place overwrite save requested when file length changed or no file backing exists.
    #[error("in-place save is only available for overwrite-only edits on file-backed documents")]
    InPlaceSaveUnavailable,

    /// Save requested on an in-memory document with no target path.
    #[error("document has no backing file path; use Save As")]
    NoBackingFile,

    /// Long-running operation (such as search) was cancelled.
    #[error("operation cancelled")]
    Cancelled,

    /// Patch export or import failed validation or exceeded format limits.
    #[error("patch error: {0}")]
    PatchError(String),

    /// Byte fill or bitwise/arithmetic transform failed validation or exceeded limits.
    #[error("transform error: {0}")]
    TransformError(String),
}

/// Describes [`CoreError::ExternalModification`], which also covers changes that kept the
/// file's length (a rewrite in place, or a replacement of the same size).
fn external_modification_message(expected_len: u64, actual_len: u64) -> String {
    if expected_len == actual_len {
        format!(
            "backing file modified externally (still {expected_len} bytes, but changed since \
             it was opened or saved)"
        )
    } else {
        format!(
            "backing file modified externally (expected {expected_len} bytes, found \
             {actual_len} bytes)"
        )
    }
}
