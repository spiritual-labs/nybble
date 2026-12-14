use std::sync::{Arc, RwLock};

use crate::{ByteSource, CoreError};

/// Selects which buffer a [`Piece`] reads from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BufferKind {
    /// Immutable original backing source (file or initial bytes).
    Original,
    /// Append-only in-memory edit buffer.
    Add,
}

/// Contiguous span in either the original source or the append-only add buffer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Piece {
    /// Source buffer for this span.
    pub buffer: BufferKind,
    /// Starting byte offset inside the selected buffer.
    pub start: u64,
    /// Number of bytes in this span.
    pub len: u64,
}

/// Append-only edit storage shared across [`PieceTable`] and its snapshots.
#[derive(Debug, Clone, Default)]
pub struct AddBuffer {
    bytes: Arc<RwLock<Vec<u8>>>,
}

impl AddBuffer {
    fn append(&self, data: &[u8]) -> (u64, u64) {
        let mut guard = self.bytes.write().expect("add buffer lock poisoned");
        let start = guard.len() as u64;
        guard.extend_from_slice(data);
        (start, data.len() as u64)
    }

    fn read_at(&self, offset: u64, buf: &mut [u8]) -> usize {
        let guard = self.bytes.read().expect("add buffer lock poisoned");
        let start = offset as usize;
        if start >= guard.len() || buf.is_empty() {
            return 0;
        }
        let count = buf.len().min(guard.len() - start);
        buf[..count].copy_from_slice(&guard[start..start + count]);
        count
    }

    /// Total bytes appended across the editing session.
    pub fn len(&self) -> usize {
        self.bytes.read().expect("add buffer lock poisoned").len()
    }

    /// Returns `true` if no bytes have been appended.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// Immutable, `O(1)`-cloneable snapshot of a [`PieceTable`].
#[derive(Debug, Clone)]
pub struct PieceTableSnapshot {
    pieces: Arc<[Piece]>,
    add_buffer: AddBuffer,
    total_len: u64,
}

impl PieceTableSnapshot {
    /// Total logical document length in bytes.
    pub fn len(&self) -> u64 {
        self.total_len
    }

    /// Returns `true` if the document is empty.
    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Number of pieces in the table.
    pub fn piece_count(&self) -> usize {
        self.pieces.len()
    }

    /// Piece slice.
    pub fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    /// Reads bytes from this piece-table snapshot using `original` for [`BufferKind::Original`].
    pub fn read_at(
        &self,
        original: &dyn ByteSource,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, CoreError> {
        read_pieces_at(
            &self.pieces,
            &self.add_buffer,
            self.total_len,
            original,
            offset,
            buf,
        )
    }
}

/// Piece table managing edits over large backing sources without copying untouched spans.
#[derive(Debug, Clone)]
pub struct PieceTable {
    pieces: Arc<[Piece]>,
    add_buffer: AddBuffer,
    total_len: u64,
}

impl PieceTable {
    /// Creates a new piece table spanning `[0, original_len)` of the original source.
    pub fn new(original_len: u64) -> Self {
        let pieces: Arc<[Piece]> = if original_len == 0 {
            Arc::from([])
        } else {
            Arc::from([Piece {
                buffer: BufferKind::Original,
                start: 0,
                len: original_len,
            }])
        };
        Self {
            pieces,
            add_buffer: AddBuffer::default(),
            total_len: original_len,
        }
    }

    /// Total logical length in bytes.
    pub fn len(&self) -> u64 {
        self.total_len
    }

    /// Returns `true` if the logical length is zero.
    pub fn is_empty(&self) -> bool {
        self.total_len == 0
    }

    /// Number of pieces currently in the table.
    pub fn piece_count(&self) -> usize {
        self.pieces.len()
    }

    /// Slice of pieces in document order.
    pub fn pieces(&self) -> &[Piece] {
        &self.pieces
    }

    /// Returns an `O(1)` immutable snapshot of the current piece table.
    pub fn snapshot(&self) -> PieceTableSnapshot {
        PieceTableSnapshot {
            pieces: Arc::clone(&self.pieces),
            add_buffer: self.add_buffer.clone(),
            total_len: self.total_len,
        }
    }

    /// Returns the raw `Arc<[Piece]>` handle for cheap undo/redo records.
    pub fn pieces_arc(&self) -> Arc<[Piece]> {
        Arc::clone(&self.pieces)
    }

    /// Restores a previously captured piece slice and logical length (used by undo/redo).
    pub fn restore_pieces(&mut self, pieces: Arc<[Piece]>, total_len: u64) {
        self.pieces = pieces;
        self.total_len = total_len;
    }

    /// Inserts `data` at `offset`, coalescing consecutive append-buffer writes when adjacent.
    pub fn insert(&mut self, offset: u64, data: &[u8]) -> Result<(), CoreError> {
        if offset > self.total_len {
            return Err(CoreError::OutOfBounds {
                offset,
                len: self.total_len,
            });
        }
        if data.is_empty() {
            return Ok(());
        }

        let (add_start, add_len) = self.add_buffer.append(data);
        let new_piece = Piece {
            buffer: BufferKind::Add,
            start: add_start,
            len: add_len,
        };

        let mut next = Vec::with_capacity(self.pieces.len() + 2);
        let mut cursor = 0u64;
        let mut inserted = false;

        for &piece in self.pieces.iter() {
            let piece_end = cursor + piece.len;
            if !inserted && offset == cursor {
                push_coalesced(&mut next, new_piece);
                inserted = true;
                push_coalesced(&mut next, piece);
            } else if !inserted && offset > cursor && offset < piece_end {
                let left_len = offset - cursor;
                let right_len = piece_end - offset;
                push_coalesced(
                    &mut next,
                    Piece {
                        buffer: piece.buffer,
                        start: piece.start,
                        len: left_len,
                    },
                );
                push_coalesced(&mut next, new_piece);
                push_coalesced(
                    &mut next,
                    Piece {
                        buffer: piece.buffer,
                        start: piece.start + left_len,
                        len: right_len,
                    },
                );
                inserted = true;
            } else {
                push_coalesced(&mut next, piece);
            }
            cursor = piece_end;
        }

        if !inserted {
            // offset == self.total_len
            push_coalesced(&mut next, new_piece);
        }

        self.pieces = Arc::from(next);
        self.total_len = self
            .total_len
            .checked_add(add_len)
            .ok_or(CoreError::OutOfBounds {
                offset,
                len: self.total_len,
            })?;
        Ok(())
    }

    /// Deletes `len` bytes starting at `offset`.
    pub fn delete(&mut self, offset: u64, len: u64) -> Result<(), CoreError> {
        let del_end = offset
            .checked_add(len)
            .filter(|&end| end <= self.total_len)
            .ok_or(CoreError::OutOfBounds {
                offset,
                len: self.total_len,
            })?;
        if len == 0 {
            return Ok(());
        }

        let mut next = Vec::with_capacity(self.pieces.len() + 1);
        let mut cursor = 0u64;

        for &piece in self.pieces.iter() {
            let piece_end = cursor + piece.len;
            if piece_end <= offset || cursor >= del_end {
                // Entirely outside deleted range
                push_coalesced(&mut next, piece);
            } else {
                // Keep prefix before `offset`
                if offset > cursor {
                    push_coalesced(
                        &mut next,
                        Piece {
                            buffer: piece.buffer,
                            start: piece.start,
                            len: offset - cursor,
                        },
                    );
                }
                // Keep suffix after `del_end`
                if piece_end > del_end {
                    let skip = del_end - cursor;
                    push_coalesced(
                        &mut next,
                        Piece {
                            buffer: piece.buffer,
                            start: piece.start + skip,
                            len: piece_end - del_end,
                        },
                    );
                }
            }
            cursor = piece_end;
        }

        self.pieces = Arc::from(next);
        self.total_len -= len;
        Ok(())
    }

    /// Overwrites bytes starting at `offset`, extending the document if `offset + data.len()`
    /// passes EOF.
    pub fn overwrite(&mut self, offset: u64, data: &[u8]) -> Result<(), CoreError> {
        if offset > self.total_len {
            return Err(CoreError::OutOfBounds {
                offset,
                len: self.total_len,
            });
        }
        if data.is_empty() {
            return Ok(());
        }

        let overwrite_len = (data.len() as u64).min(self.total_len - offset);
        if overwrite_len > 0 {
            self.delete(offset, overwrite_len)?;
        }
        self.insert(offset, data)
    }

    /// Replaces strictly sorted, non-overlapping spans of `match_len` bytes at `offsets`
    /// with `replacement` in a single `O(P + N)` linear pass.
    pub fn replace_sorted_non_overlapping(
        &mut self,
        offsets: &[u64],
        match_len: u64,
        replacement: &[u8],
    ) -> Result<(), CoreError> {
        if offsets.is_empty() || match_len == 0 {
            return Ok(());
        }

        let mut prev_end = 0u64;
        for &off in offsets {
            let end = off
                .checked_add(match_len)
                .filter(|&e| e <= self.total_len)
                .ok_or(CoreError::OutOfBounds {
                    offset: off,
                    len: self.total_len,
                })?;
            if off < prev_end {
                return Err(CoreError::OutOfBounds {
                    offset: off,
                    len: self.total_len,
                });
            }
            prev_end = end;
        }

        let removed =
            (offsets.len() as u64)
                .checked_mul(match_len)
                .ok_or(CoreError::OutOfBounds {
                    offset: self.total_len,
                    len: self.total_len,
                })?;
        let added = (offsets.len() as u64)
            .checked_mul(replacement.len() as u64)
            .ok_or(CoreError::OutOfBounds {
                offset: self.total_len,
                len: self.total_len,
            })?;
        let new_len = self
            .total_len
            .checked_sub(removed)
            .and_then(|v| v.checked_add(added))
            .ok_or(CoreError::OutOfBounds {
                offset: self.total_len,
                len: self.total_len,
            })?;

        let rep_piece = if replacement.is_empty() {
            None
        } else {
            let (start, len) = self.add_buffer.append(replacement);
            Some(Piece {
                buffer: BufferKind::Add,
                start,
                len,
            })
        };

        let extra_cap = if rep_piece.is_some() {
            offsets.len() * 2
        } else {
            offsets.len()
        };
        let mut next = Vec::with_capacity(self.pieces.len() + extra_cap);
        let mut cur_off_idx = 0usize;
        let mut doc_pos = 0u64;

        for &orig_piece in self.pieces.iter() {
            let mut rem = orig_piece;
            while rem.len > 0 {
                if cur_off_idx >= offsets.len() {
                    doc_pos += rem.len;
                    push_coalesced(&mut next, rem);
                    break;
                }

                let del_start = offsets[cur_off_idx];
                let del_end = del_start + match_len;

                if doc_pos + rem.len <= del_start {
                    doc_pos += rem.len;
                    push_coalesced(&mut next, rem);
                    break;
                }

                if doc_pos < del_start {
                    let keep = del_start - doc_pos;
                    push_coalesced(
                        &mut next,
                        Piece {
                            buffer: rem.buffer,
                            start: rem.start,
                            len: keep,
                        },
                    );
                    rem.start += keep;
                    rem.len -= keep;
                    doc_pos += keep;
                }

                if doc_pos == del_start
                    && let Some(rp) = rep_piece
                {
                    push_coalesced(&mut next, rp);
                }

                let drop_len = (del_end - doc_pos).min(rem.len);
                rem.start += drop_len;
                rem.len -= drop_len;
                doc_pos += drop_len;
                if doc_pos == del_end {
                    cur_off_idx += 1;
                }
            }
        }

        self.pieces = Arc::from(next);
        self.total_len = new_len;
        Ok(())
    }

    /// Returns `true` when the document length equals `original_len` and every
    /// [`BufferKind::Original`] piece remains at its original byte offset.
    pub fn is_overwrite_only(&self, original_len: u64) -> bool {
        if self.total_len != original_len {
            return false;
        }
        let mut doc_offset = 0u64;
        for piece in self.pieces.iter() {
            if piece.buffer == BufferKind::Original && piece.start != doc_offset {
                return false;
            }
            doc_offset += piece.len;
        }
        doc_offset == original_len
    }

    /// Returns `(doc_offset, add_start, len)` tuples for every [`BufferKind::Add`] piece.
    pub fn add_spans(&self) -> Vec<(u64, u64, u64)> {
        let mut spans = Vec::new();
        let mut doc_offset = 0u64;
        for piece in self.pieces.iter() {
            if piece.buffer == BufferKind::Add {
                spans.push((doc_offset, piece.start, piece.len));
            }
            doc_offset += piece.len;
        }
        spans
    }

    /// Returns sorted, coalesced half-open `[start, end)` doc-offset ranges overlapping `[start, end)`
    /// backed by edited [`BufferKind::Add`] pieces.
    pub fn dirty_ranges_in(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        if start >= end {
            return Vec::new();
        }
        let mut out: Vec<(u64, u64)> = Vec::new();
        let mut doc_offset = 0u64;
        for piece in self.pieces.iter() {
            let piece_end = doc_offset + piece.len;
            if piece_end <= start {
                doc_offset = piece_end;
                continue;
            }
            if doc_offset >= end {
                break;
            }
            if piece.buffer == BufferKind::Add {
                let s = doc_offset.max(start);
                let e = piece_end.min(end);
                if s < e {
                    if let Some(prev) = out.last_mut()
                        && prev.1 == s
                    {
                        prev.1 = e;
                    } else {
                        out.push((s, e));
                    }
                }
            }
            doc_offset = piece_end;
        }
        out
    }

    /// Reads bytes from [`BufferKind::Add`] directly by add-buffer offset (used by in-place save).
    pub(crate) fn read_add_buffer_at(&self, add_start: u64, buf: &mut [u8]) -> usize {
        self.add_buffer.read_at(add_start, buf)
    }

    /// Reads up to `buf.len()` logical bytes starting at `offset`.
    pub fn read_at(
        &self,
        original: &dyn ByteSource,
        offset: u64,
        buf: &mut [u8],
    ) -> Result<usize, CoreError> {
        read_pieces_at(
            &self.pieces,
            &self.add_buffer,
            self.total_len,
            original,
            offset,
            buf,
        )
    }
}

fn push_coalesced(out: &mut Vec<Piece>, next: Piece) {
    if next.len == 0 {
        return;
    }
    if let Some(prev) = out.last_mut()
        && prev.buffer == next.buffer
        && prev.start + prev.len == next.start
    {
        prev.len += next.len;
        return;
    }
    out.push(next);
}

fn read_pieces_at(
    pieces: &[Piece],
    add_buffer: &AddBuffer,
    total_len: u64,
    original: &dyn ByteSource,
    offset: u64,
    buf: &mut [u8],
) -> Result<usize, CoreError> {
    if offset >= total_len || buf.is_empty() {
        return Ok(0);
    }

    let to_read = (total_len - offset).min(buf.len() as u64) as usize;
    let target_end = offset + to_read as u64;
    let mut written = 0usize;
    let mut doc_cursor = 0u64;

    for &piece in pieces {
        let piece_end = doc_cursor + piece.len;
        if piece_end <= offset {
            doc_cursor = piece_end;
            continue;
        }
        if doc_cursor >= target_end {
            break;
        }

        let start_in_piece = offset.saturating_sub(doc_cursor);
        let end_in_piece = (target_end - doc_cursor).min(piece.len);
        let span_len = (end_in_piece - start_in_piece) as usize;
        let src_offset = piece.start + start_in_piece;
        let dst = &mut buf[written..written + span_len];

        let got = match piece.buffer {
            BufferKind::Original => original.read_at(src_offset, dst)?,
            BufferKind::Add => add_buffer.read_at(src_offset, dst),
        };
        written += got;
        if got < span_len {
            break;
        }

        doc_cursor = piece_end;
    }

    Ok(written)
}
