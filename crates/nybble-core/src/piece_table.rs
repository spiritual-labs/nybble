use std::ops::Range;
use std::sync::{Arc, RwLock};

use crate::{ByteSource, CoreError, MatchRuns};

/// Most pieces in one [`Chunk`].
#[cfg(not(test))]
const MAX_CHUNK_PIECES: usize = 1024;
/// So few that the edits of the unit tests keep crossing the borders of chunks.
#[cfg(test)]
const MAX_CHUNK_PIECES: usize = 4;

/// Most bytes that [`PieceTable::replace_matches`] stores to repeat a replacement.
const MAX_REPLACEMENT_BLOCK_BYTES: u64 = 64 * 1024;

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

/// Consecutive pieces and the number of bytes they cover. Never empty.
#[derive(Debug, Clone)]
struct Chunk {
    pieces: Arc<[Piece]>,
    len: u64,
}

/// Splits `pieces` evenly into as few chunks as possible.
fn split_into_chunks(pieces: &[Piece]) -> impl Iterator<Item = Chunk> {
    let count = pieces.len().div_ceil(MAX_CHUNK_PIECES).max(1);
    let size = pieces.len().div_ceil(count).max(1);
    pieces.chunks(size).map(|pieces| Chunk {
        pieces: Arc::from(pieces),
        len: pieces.iter().map(|piece| piece.len).sum(),
    })
}

/// Immutable, `O(1)`-cloneable list of the pieces of a document in document order.
///
/// An edit copies only the chunks of the list that it touches and shares all others with the
/// version before it. Edits and undo steps therefore stay cheap even after millions of matches
/// were replaced, each of which can leave two pieces behind.
#[derive(Debug, Clone)]
pub struct PieceList {
    /// Each chunk with the document offset it starts at.
    chunks: Arc<[(u64, Chunk)]>,
}

impl PieceList {
    fn new(chunks: impl Iterator<Item = Chunk>) -> Self {
        let mut end = 0u64;
        let with_start = |chunk: Chunk| {
            let start = end;
            end += chunk.len;
            (start, chunk)
        };
        Self {
            chunks: chunks.map(with_start).collect(),
        }
    }

    /// Number of pieces.
    pub fn len(&self) -> usize {
        let chunks = self.chunks.iter();
        chunks.map(|(_, chunk)| chunk.pieces.len()).sum()
    }

    /// Returns `true` if there are no pieces because the document is empty.
    pub fn is_empty(&self) -> bool {
        self.chunks.is_empty()
    }

    /// Iterates over all pieces.
    pub fn iter(&self) -> impl Iterator<Item = &Piece> {
        self.iter_from(0).1
    }

    /// Iterates over the pieces from the chunk at `offset` on, and returns the document offset
    /// that the first of them starts at.
    fn iter_from(&self, offset: u64) -> (u64, impl Iterator<Item = &Piece>) {
        self.pieces_in(self.chunk_at(offset)..self.chunks.len())
    }

    /// Iterates over the pieces in `chunks`, and returns the document offset that the first of
    /// them starts at.
    fn pieces_in(&self, chunks: Range<usize>) -> (u64, impl Iterator<Item = &Piece>) {
        let chunks = &self.chunks[chunks];
        let start = chunks.first().map_or(0, |(start, _)| *start);
        let pieces = chunks.iter().flat_map(|(_, chunk)| chunk.pieces.iter());
        (start, pieces)
    }

    /// Returns the index of the first chunk that ends at or after `offset`.
    fn chunk_at(&self, offset: u64) -> usize {
        let before = self.chunks.partition_point(|(start, _)| *start < offset);
        before.saturating_sub(1)
    }

    /// Returns the chunks that an edit of the bytes `start..end` rebuilds: all that contain or
    /// border on one of them, so that pieces can be joined there.
    fn chunks_at(&self, start: u64, end: u64) -> Range<usize> {
        let last = self.chunks.partition_point(|(start, _)| *start <= end);
        self.chunk_at(start)..last
    }

    /// Returns the list with `pieces` in place of those in `chunks`.
    fn with_replaced(&self, chunks: Range<usize>, pieces: &[Piece]) -> Self {
        let before = self.chunks[..chunks.start].iter();
        let after = self.chunks[chunks.end..].iter();
        Self::new(
            before
                .map(|(_, chunk)| chunk.clone())
                .chain(split_into_chunks(pieces))
                .chain(after.map(|(_, chunk)| chunk.clone())),
        )
    }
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
    pieces: PieceList,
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

    /// Pieces in document order.
    pub fn pieces(&self) -> &PieceList {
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
    pieces: PieceList,
    add_buffer: AddBuffer,
    total_len: u64,
}

impl PieceTable {
    /// Creates a new piece table spanning `[0, original_len)` of the original source.
    pub fn new(original_len: u64) -> Self {
        let pieces = if original_len == 0 {
            Vec::new()
        } else {
            vec![Piece {
                buffer: BufferKind::Original,
                start: 0,
                len: original_len,
            }]
        };
        Self {
            pieces: PieceList::new(split_into_chunks(&pieces)),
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

    /// Pieces in document order. Cloning the list is `O(1)`, as undo/redo records do.
    pub fn pieces(&self) -> &PieceList {
        &self.pieces
    }

    /// Returns an `O(1)` immutable snapshot of the current piece table.
    pub fn snapshot(&self) -> PieceTableSnapshot {
        PieceTableSnapshot {
            pieces: self.pieces.clone(),
            add_buffer: self.add_buffer.clone(),
            total_len: self.total_len,
        }
    }

    /// Restores a previously captured piece list and logical length (used by undo/redo).
    pub fn restore_pieces(&mut self, pieces: PieceList, total_len: u64) {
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

        let chunks = self.pieces.chunks_at(offset, offset);
        let (mut cursor, pieces) = self.pieces.pieces_in(chunks.clone());
        let mut next = Vec::new();
        let mut inserted = false;

        for &piece in pieces {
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

        self.pieces = self.pieces.with_replaced(chunks, &next);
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

        let chunks = self.pieces.chunks_at(offset, del_end);
        let (mut cursor, pieces) = self.pieces.pieces_in(chunks.clone());
        let mut next = Vec::new();

        for &piece in pieces {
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

        self.pieces = self.pieces.with_replaced(chunks, &next);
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

    /// Replaces all `matches` with `replacement` in a single `O(P + N)` linear pass over the
    /// pieces and the runs of adjacent matches.
    pub fn replace_matches(
        &mut self,
        matches: &MatchRuns,
        replacement: &[u8],
    ) -> Result<(), CoreError> {
        let runs = matches.runs();
        let Some(last_run) = runs.last() else {
            return Ok(());
        };
        let replacement_len = replacement.len() as u64;
        let kept_len = self
            .total_len
            .checked_sub(matches.byte_len())
            .filter(|_| last_run.end <= self.total_len);
        let added_len = matches.count().checked_mul(replacement_len);
        let new_len = kept_len
            .zip(added_len)
            .and_then(|(kept, added)| kept.checked_add(added))
            .ok_or(CoreError::OutOfBounds {
                offset: last_run.end,
                len: self.total_len,
            })?;

        // All replacements read from one block that repeats `replacement`, so that a run of
        // adjacent matches becomes one piece (or one per full block) instead of one per match.
        let matches_in = |run: &Range<u64>| (run.end - run.start) / matches.match_len();
        let longest_run = runs.iter().map(matches_in).max().unwrap_or(1);
        let repeats = (MAX_REPLACEMENT_BLOCK_BYTES / replacement_len.max(1)).clamp(1, longest_run);
        let (block_start, block_len) = self
            .add_buffer
            .append(&replacement.repeat(repeats as usize));

        let mut chunks = Vec::new();
        let mut next = Vec::new();
        let mut runs = runs.iter().peekable();

        for (start, chunk) in self.pieces.chunks.iter() {
            // A chunk that no match touches or borders on stays shared with the list before.
            if runs.peek().is_none_or(|run| run.start > start + chunk.len) {
                chunks.extend(split_into_chunks(&next));
                next.clear();
                chunks.push(chunk.clone());
                continue;
            }

            let mut doc_pos = *start;
            for &orig_piece in chunk.pieces.iter() {
                let mut rem = orig_piece;
                while rem.len > 0 {
                    // Keeps `next` small. Its last piece may still be joined with the next one.
                    if next.len() > MAX_CHUNK_PIECES {
                        let last = next.len() - 1;
                        chunks.extend(split_into_chunks(&next[..last]));
                        next.drain(..last);
                    }

                    // Not sooner, so that the chunk after a match is rebuilt and joined, too.
                    runs.next_if(|run| run.end == doc_pos);
                    let Some(run) = runs.peek().filter(|run| run.start < doc_pos + rem.len) else {
                        doc_pos += rem.len;
                        push_coalesced(&mut next, rem);
                        break;
                    };

                    if doc_pos < run.start {
                        let keep = run.start - doc_pos;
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

                    if doc_pos == run.start {
                        let mut left = matches_in(run) * replacement_len;
                        while left > 0 {
                            let len = left.min(block_len);
                            push_coalesced(
                                &mut next,
                                Piece {
                                    buffer: BufferKind::Add,
                                    start: block_start,
                                    len,
                                },
                            );
                            left -= len;
                        }
                    }

                    let drop_len = (run.end - doc_pos).min(rem.len);
                    rem.start += drop_len;
                    rem.len -= drop_len;
                    doc_pos += drop_len;
                }
            }
        }

        let chunks = chunks.into_iter().chain(split_into_chunks(&next));
        self.pieces = PieceList::new(chunks);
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
        let (mut doc_offset, pieces) = self.pieces.iter_from(start);
        for piece in pieces {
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
    pieces: &PieceList,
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
    let (mut doc_cursor, pieces) = pieces.iter_from(offset);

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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SearchMatch, SliceSource};

    /// Bytes of a document and whether each was edited.
    type Model = Vec<(u8, bool)>;

    fn edited(bytes: &[u8]) -> impl Iterator<Item = (u8, bool)> {
        bytes.iter().map(|&byte| (byte, true))
    }

    fn assert_matches_model(
        pieces: &PieceList,
        table: &PieceTable,
        src: &SliceSource,
        model: &Model,
    ) {
        let mut bytes = vec![0; model.len() + 1];
        let snapshot = PieceTableSnapshot {
            pieces: pieces.clone(),
            add_buffer: table.add_buffer.clone(),
            total_len: model.len() as u64,
        };
        let read = snapshot.read_at(src, 0, &mut bytes).unwrap();
        assert!(bytes[..read].iter().eq(model.iter().map(|(byte, _)| byte)));
        // Reads and dirty ranges can start in any chunk.
        for (offset, (byte, _)) in (0u64..).zip(model) {
            let read = snapshot.read_at(src, offset, &mut bytes[..1]).unwrap();
            assert_eq!((read, bytes[0]), (1, *byte), "byte {offset}");
        }
        let mut end = 0;
        for (start, chunk) in pieces.chunks.iter() {
            assert!((1..=MAX_CHUNK_PIECES).contains(&chunk.pieces.len()));
            assert_eq!(chunk.len, chunk.pieces.iter().map(|piece| piece.len).sum());
            assert_eq!(*start, end);
            end += chunk.len;
        }
        // Edits join pieces across the borders of chunks, too.
        let mut neighbours = pieces.iter().zip(pieces.iter().skip(1));
        assert!(neighbours.all(|(a, b)| a.buffer != b.buffer || a.start + a.len != b.start));
    }

    #[test]
    fn edits_match_a_byte_vector_across_chunk_borders() {
        let initial: Vec<u8> = (0..60).collect();
        let src = SliceSource::from(initial.clone());
        let mut table = PieceTable::new(src.len());
        let mut model: Model = initial.iter().map(|&byte| (byte, false)).collect();
        let mut versions = Vec::new();
        let mut state = 0x2545_F491_4F6C_DD1Du64;
        let mut random = |below: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % below as u64) as usize
        };

        for step in 0..600usize {
            let at = random(model.len() + 1);
            let data: Vec<u8> = (0..random(5)).map(|i| (step + i) as u8).collect();
            match random(6) {
                0 | 1 => {
                    table.insert(at as u64, &data).unwrap();
                    model.splice(at..at, edited(&data));
                }
                2 => {
                    table.overwrite(at as u64, &data).unwrap();
                    let end = (at + data.len()).min(model.len());
                    model.splice(at..end, edited(&data));
                }
                3 => {
                    let len = random(model.len() - at + 1).min(30);
                    table.delete(at as u64, len as u64).unwrap();
                    model.drain(at..at + len);
                }
                4 => {
                    let match_len = 1 + random(3);
                    let mut matches = MatchRuns::default();
                    let mut next = Model::new();
                    let mut pos = 0;
                    while pos < model.len() {
                        if pos + match_len <= model.len() && random(3) == 0 && next.len() < 200 {
                            assert!(matches.push(SearchMatch {
                                offset: pos as u64,
                                len: match_len,
                            }));
                            next.extend(edited(&data));
                            pos += match_len;
                        } else {
                            next.push(model[pos]);
                            pos += 1;
                        }
                    }
                    table.replace_matches(&matches, &data).unwrap();
                    model = next;
                }
                _ if !versions.is_empty() => {
                    let (pieces, bytes): &(PieceList, Model) = &versions[random(versions.len())];
                    table.restore_pieces(pieces.clone(), bytes.len() as u64);
                    model.clone_from(bytes);
                }
                _ => {}
            }

            assert_eq!(table.len(), model.len() as u64, "step {step}");
            assert_matches_model(table.pieces(), &table, &src, &model);
            let start = random(model.len() + 1);
            let dirty = table.dirty_ranges_in(start as u64, table.len());
            let is_dirty = |pos: usize| {
                dirty
                    .iter()
                    .any(|&(from, to)| (from..to).contains(&(pos as u64)))
            };
            assert!((start..model.len()).all(|pos| is_dirty(pos) == model[pos].1));
            if step % 40 == 0 {
                versions.push((table.pieces().clone(), model.clone()));
            }
        }
        assert!(versions.iter().any(|(pieces, _)| pieces.chunks.len() > 5));
        // The edits left every version that was kept as it was.
        for (pieces, bytes) in &versions {
            assert_matches_model(pieces, &table, &src, bytes);
        }
    }

    #[test]
    fn an_edit_copies_only_the_chunks_it_touches() {
        let mut matches = MatchRuns::default();
        for i in 0..500 {
            matches.push(SearchMatch {
                offset: i * 10,
                len: 1,
            });
        }
        let mut table = PieceTable::new(5_000);
        table.replace_matches(&matches, b"ab").unwrap();
        let before = table.pieces().clone();
        assert_eq!(before.len(), 1_000);
        assert!(before.chunks.len() < 260);
        // Reads use `iter_from`, which skips the chunks before the offset.
        assert!(before.iter_from(2_500).0 > 2_450);

        for edit in [
            |table: &mut PieceTable| table.insert(2_500, b"x"),
            |table: &mut PieceTable| table.overwrite(2_505, b"y"),
            |table: &mut PieceTable| table.delete(2_510, 3),
            |table: &mut PieceTable| {
                let mut matches = MatchRuns::default();
                matches.push(SearchMatch {
                    offset: 2_520,
                    len: 1,
                });
                table.replace_matches(&matches, b"z")
            },
        ] {
            edit(&mut table).unwrap();
            let is_shared = |(_, chunk): &&(u64, Chunk)| {
                let mut old = before.chunks.iter();
                old.any(|(_, old)| Arc::ptr_eq(&old.pieces, &chunk.pieces))
            };
            let chunks = &table.pieces().chunks;
            let shared = chunks.iter().filter(is_shared).count();
            assert!(shared > 240 && chunks.len() - shared <= 8, "{shared}");
        }
    }

    #[test]
    fn edits_leave_few_pieces_and_no_tiny_chunks() {
        // Bytes typed one after the other are one piece, wherever a chunk ends.
        let mut typed = PieceTable::new(100);
        let mut places = std::collections::BTreeSet::new();
        for i in 0..99 {
            let place = 1 + i * 37 % 99;
            let offset = place + 2 * places.range(..place).count() as u64;
            typed.insert(offset, b"x").unwrap();
            typed.insert(offset + 1, b"y").unwrap();
            places.insert(place);
            assert_eq!(typed.piece_count(), 2 * places.len() + 1);
        }

        // Once two of them are removed, the original bytes around them are one piece again.
        for i in 0..99 {
            let offset = i * 3 + 1;
            let mut deleted = typed.clone();
            deleted.delete(offset, 2).unwrap();
            let mut replaced = typed.clone();
            let mut matches = MatchRuns::default();
            matches.push(SearchMatch { offset, len: 2 });
            replaced.replace_matches(&matches, b"").unwrap();
            assert_eq!((deleted.piece_count(), replaced.piece_count()), (197, 197));
        }

        // Edits at one place keep splitting a chunk there, into parts of similar size.
        let mut table = PieceTable::new(100);
        for _ in 0..100 {
            table.insert(50, b"x").unwrap();
        }
        assert_eq!(table.piece_count(), 102);
        assert!(table.pieces().chunks.len() <= 51);
    }

    #[test]
    fn adjacent_matches_are_replaced_by_few_pieces() {
        let mut matches = MatchRuns::default();
        for offset in 0..200_000 {
            matches.push(SearchMatch { offset, len: 1 });
        }
        let mut table = PieceTable::new(200_001);
        table.replace_matches(&matches, b"xyz").unwrap();
        assert_eq!(table.len(), 600_001);
        assert!(table.piece_count() <= 11, "{}", table.piece_count());
        assert_eq!(table.dirty_ranges_in(0, table.len()), [(0, 600_000)]);

        let src = SliceSource::from(vec![b'.'; 200_001]);
        let mut bytes = vec![0; 600_001];
        assert_eq!(table.read_at(&src, 0, &mut bytes).unwrap(), 600_001);
        assert_eq!(bytes, [b"xyz".repeat(200_000), b".".to_vec()].concat());
        assert!(table.add_buffer.len() as u64 <= MAX_REPLACEMENT_BLOCK_BYTES);
    }
}
