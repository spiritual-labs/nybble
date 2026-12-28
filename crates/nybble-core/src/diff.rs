use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::{ByteSource, CoreError};

const DIFF_CHUNK_BYTES: usize = 256 * 1024;
const DEFAULT_MAX_HUNKS: usize = 100_000;
const DEFAULT_STRUCTURAL_MAX_BYTES: u64 = 4 * 1024 * 1024;
const MAX_ANCHOR_POSITIONS_PER_KEY: usize = 4;

/// Kind of change represented by a [`DiffHunk`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DiffKind {
    /// Bytes differ or were replaced across both sides.
    Modified,
    /// Bytes exist only in the right/target side.
    Inserted,
    /// Bytes exist only in the left/source side.
    Deleted,
}

/// Comparison strategy used by [`diff_sources`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DiffMode {
    /// Automatically select `Structural` when both sides fit within
    /// `structural_max_bytes`, otherwise fall back to streaming `Aligned`.
    #[default]
    Auto,
    /// Fixed-offset streaming byte comparison (`O(1)` RAM for multi-GB files).
    Aligned,
    /// Anchor-assisted insert/delete/replace diff for bounded binary sizes.
    Structural,
}

impl DiffMode {
    /// Human-readable short label.
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Auto",
            Self::Aligned => "Aligned",
            Self::Structural => "Structural",
        }
    }

    /// Cycles to the next diff mode in UI order.
    pub fn next(self) -> Self {
        match self {
            Self::Auto => Self::Aligned,
            Self::Aligned => Self::Structural,
            Self::Structural => Self::Auto,
        }
    }
}

/// Single differing byte region pairing a left/source span with a right/target span.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffHunk {
    /// Start byte offset in the left source.
    pub left_offset: u64,
    /// Byte length in the left source (`0` for pure insertion).
    pub left_len: u64,
    /// Start byte offset in the right target.
    pub right_offset: u64,
    /// Byte length in the right target (`0` for pure deletion).
    pub right_len: u64,
    /// Change classification.
    pub kind: DiffKind,
}

/// Resource limits and mode selection for [`diff_sources`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffOptions {
    /// Selected comparison algorithm.
    pub mode: DiffMode,
    /// Maximum number of hunks recorded before truncating (`differing_bytes` still completes).
    pub max_hunks: usize,
    /// Maximum file size per side eligible for structural insert/delete diffing.
    pub structural_max_bytes: u64,
}

impl Default for DiffOptions {
    fn default() -> Self {
        Self {
            mode: DiffMode::Auto,
            max_hunks: DEFAULT_MAX_HUNKS,
            structural_max_bytes: DEFAULT_STRUCTURAL_MAX_BYTES,
        }
    }
}

/// Progress snapshot emitted during [`diff_sources`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiffProgress {
    /// Bytes scanned so far.
    pub scanned_bytes: u64,
    /// Total bytes expected for the scan.
    pub total_bytes: u64,
    /// Number of hunks recorded so far.
    pub hunk_count: usize,
}

/// Completed comparison summary and hunk list returned by [`diff_sources`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffResult {
    /// Actual mode executed (`Aligned` or `Structural`).
    pub mode_used: DiffMode,
    /// Total byte length of the left source.
    pub left_len: u64,
    /// Total byte length of the right target.
    pub right_len: u64,
    /// Differing hunks in strictly ascending offset order.
    pub hunks: Vec<DiffHunk>,
    /// Total count of modified/inserted/deleted bytes across the comparison.
    pub differing_bytes: u64,
    /// `true` if `max_hunks` capped the recorded hunk list.
    pub truncated: bool,
}

impl DiffResult {
    /// Returns `true` if both sources are byte-for-byte identical.
    pub fn is_identical(&self) -> bool {
        self.left_len == self.right_len && self.hunks.is_empty() && self.differing_bytes == 0
    }

    /// Returns the index and reference of the first hunk at or after `left_offset`.
    pub fn hunk_at_or_after(&self, left_offset: u64) -> Option<(usize, &DiffHunk)> {
        let idx = self.hunks.partition_point(|h| h.left_offset < left_offset);
        self.hunks.get(idx).map(|h| (idx, h))
    }

    /// Returns the index and reference of the first hunk strictly after `left_offset`.
    pub fn next_hunk_after(&self, left_offset: u64) -> Option<(usize, &DiffHunk)> {
        let idx = self.hunks.partition_point(|h| h.left_offset <= left_offset);
        self.hunks.get(idx).map(|h| (idx, h))
    }

    /// Returns the index and reference of the last hunk strictly before `left_offset`.
    pub fn prev_hunk_before(&self, left_offset: u64) -> Option<(usize, &DiffHunk)> {
        let idx = self.hunks.partition_point(|h| h.left_offset < left_offset);
        idx.checked_sub(1)
            .and_then(|i| self.hunks.get(i).map(|h| (i, h)))
    }
}

/// Compares `left` and `right` using `options`, checking `cancel` and emitting progress.
///
/// Fails with [`CoreError::ExternalModification`] if bytes to compare are missing because a file
/// was cut short since it was opened.
pub fn diff_sources(
    left: &dyn ByteSource,
    right: &dyn ByteSource,
    options: DiffOptions,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(DiffProgress),
) -> Result<DiffResult, CoreError> {
    let left_len = left.len();
    let right_len = right.len();

    let resolved = match options.mode {
        DiffMode::Aligned => DiffMode::Aligned,
        DiffMode::Structural => {
            if left_len > options.structural_max_bytes || right_len > options.structural_max_bytes {
                return Err(CoreError::PatchError(format!(
                    "structural diff exceeds {} byte limit; use aligned mode",
                    options.structural_max_bytes
                )));
            }
            DiffMode::Structural
        }
        DiffMode::Auto => {
            if left_len <= options.structural_max_bytes && right_len <= options.structural_max_bytes
            {
                DiffMode::Structural
            } else {
                DiffMode::Aligned
            }
        }
    };

    match resolved {
        DiffMode::Aligned | DiffMode::Auto => {
            diff_aligned(left, right, options.max_hunks, cancel, &mut on_progress)
        }
        DiffMode::Structural => {
            diff_structural(left, right, options.max_hunks, cancel, &mut on_progress)
        }
    }
}

fn push_hunk(hunks: &mut Vec<DiffHunk>, max_hunks: usize, truncated: &mut bool, hunk: DiffHunk) {
    if let Some(last) = hunks.last_mut()
        && last.kind == DiffKind::Modified
        && hunk.kind == DiffKind::Modified
        && last.left_offset.saturating_add(last.left_len) == hunk.left_offset
        && last.right_offset.saturating_add(last.right_len) == hunk.right_offset
    {
        last.left_len = last.left_len.saturating_add(hunk.left_len);
        last.right_len = last.right_len.saturating_add(hunk.right_len);
        return;
    }

    if hunks.len() < max_hunks {
        hunks.push(hunk);
    } else {
        *truncated = true;
    }
}

/// Reads the bytes of `source` at `offset` into `buf`. There are fewer only where they end, which
/// for some files (see [`ByteSource::verify_unmodified`]) is before the length of `source`. Fails
/// if the file was cut short since it was opened: the missing bytes must not pass for equal ones.
fn read_chunk(source: &dyn ByteSource, offset: u64, buf: &mut [u8]) -> Result<usize, CoreError> {
    let read = source.read_at(offset, buf)?;
    if read < buf.len() {
        source.verify_unmodified()?;
    }
    Ok(read)
}

fn diff_aligned(
    left: &dyn ByteSource,
    right: &dyn ByteSource,
    max_hunks: usize,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(DiffProgress),
) -> Result<DiffResult, CoreError> {
    let left_len = left.len();
    let right_len = right.len();
    let total_bytes = left_len.max(right_len);
    // Where the bytes of each side end: at its length, unless a read shows that it has fewer.
    let mut left_end = left_len;
    let mut right_end = right_len;

    let mut buf_l = vec![0u8; DIFF_CHUNK_BYTES];
    let mut buf_r = vec![0u8; DIFF_CHUNK_BYTES];
    let mut hunks = Vec::new();
    let mut differing_bytes = 0u64;
    let mut truncated = false;
    let mut open_run_start: Option<u64> = None;

    let mut offset = 0u64;
    while offset < left_end.min(right_end) {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }

        let want = (left_end.min(right_end) - offset).min(DIFF_CHUNK_BYTES as u64) as usize;
        let nl = read_chunk(left, offset, &mut buf_l[..want])?;
        let nr = read_chunk(right, offset, &mut buf_r[..want])?;
        if nl < want {
            left_end = offset + nl as u64;
        }
        if nr < want {
            right_end = offset + nr as u64;
        }
        let n = nl.min(nr);

        if buf_l[..n] == buf_r[..n] {
            if let Some(start) = open_run_start.take() {
                let len = offset - start;
                push_hunk(
                    &mut hunks,
                    max_hunks,
                    &mut truncated,
                    DiffHunk {
                        left_offset: start,
                        left_len: len,
                        right_offset: start,
                        right_len: len,
                        kind: DiffKind::Modified,
                    },
                );
            }
        } else {
            for idx in 0..n {
                let cur = offset + idx as u64;
                if buf_l[idx] != buf_r[idx] {
                    differing_bytes = differing_bytes.saturating_add(1);
                    if open_run_start.is_none() {
                        open_run_start = Some(cur);
                    }
                } else if let Some(start) = open_run_start.take() {
                    let len = cur - start;
                    push_hunk(
                        &mut hunks,
                        max_hunks,
                        &mut truncated,
                        DiffHunk {
                            left_offset: start,
                            left_len: len,
                            right_offset: start,
                            right_len: len,
                            kind: DiffKind::Modified,
                        },
                    );
                }
            }
        }

        offset = offset.saturating_add(n as u64);
        on_progress(DiffProgress {
            scanned_bytes: offset,
            total_bytes,
            hunk_count: hunks.len(),
        });
    }

    if let Some(start) = open_run_start.take() {
        let len = offset.saturating_sub(start);
        if len > 0 {
            push_hunk(
                &mut hunks,
                max_hunks,
                &mut truncated,
                DiffHunk {
                    left_offset: start,
                    left_len: len,
                    right_offset: start,
                    right_len: len,
                    kind: DiffKind::Modified,
                },
            );
        }
    }

    if right_end > left_end {
        let tail = right_end - left_end;
        differing_bytes = differing_bytes.saturating_add(tail);
        push_hunk(
            &mut hunks,
            max_hunks,
            &mut truncated,
            DiffHunk {
                left_offset: left_end,
                left_len: 0,
                right_offset: left_end,
                right_len: tail,
                kind: DiffKind::Inserted,
            },
        );
    } else if left_end > right_end {
        let tail = left_end - right_end;
        differing_bytes = differing_bytes.saturating_add(tail);
        push_hunk(
            &mut hunks,
            max_hunks,
            &mut truncated,
            DiffHunk {
                left_offset: right_end,
                left_len: tail,
                right_offset: right_end,
                right_len: 0,
                kind: DiffKind::Deleted,
            },
        );
    }

    on_progress(DiffProgress {
        scanned_bytes: total_bytes,
        total_bytes,
        hunk_count: hunks.len(),
    });

    Ok(DiffResult {
        mode_used: DiffMode::Aligned,
        left_len,
        right_len,
        hunks,
        differing_bytes,
        truncated,
    })
}

fn diff_structural(
    left: &dyn ByteSource,
    right: &dyn ByteSource,
    max_hunks: usize,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(DiffProgress),
) -> Result<DiffResult, CoreError> {
    let left_len = left.len();
    let right_len = right.len();
    let total_bytes = left_len.max(right_len);

    if cancel.load(Ordering::Relaxed) {
        return Err(CoreError::Cancelled);
    }

    let left_bytes = read_all_bounded(left, cancel)?;
    let right_bytes = read_all_bounded(right, cancel)?;

    let min_len = left_bytes.len().min(right_bytes.len());
    let mut prefix = 0usize;
    while prefix < min_len && left_bytes[prefix] == right_bytes[prefix] {
        prefix += 1;
    }

    let mut suffix = 0usize;
    let rem_min = min_len - prefix;
    while suffix < rem_min
        && left_bytes[left_bytes.len() - 1 - suffix] == right_bytes[right_bytes.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let a = &left_bytes[prefix..left_bytes.len() - suffix];
    let b = &right_bytes[prefix..right_bytes.len() - suffix];

    let mut hunks = Vec::new();
    let mut differing_bytes = 0u64;
    let mut truncated = false;

    let anchors = if a.len() >= 8 && b.len() >= 8 {
        build_anchors(b)
    } else {
        HashMap::new()
    };

    let mut i = 0usize;
    let mut j = 0usize;
    let mut steps = 0usize;

    while i < a.len() || j < b.len() {
        steps += 1;
        if steps.is_multiple_of(1024) {
            if cancel.load(Ordering::Relaxed) {
                return Err(CoreError::Cancelled);
            }
            let cur_scanned = (prefix + i.max(j)) as u64;
            on_progress(DiffProgress {
                scanned_bytes: cur_scanned.min(total_bytes),
                total_bytes,
                hunk_count: hunks.len(),
            });
        }

        if i < a.len() && j < b.len() && a[i] == b[j] {
            i += 1;
            j += 1;
            continue;
        }

        let (next_i, next_j) = find_resync(a, b, i, j, &anchors);
        let dl = (next_i - i) as u64;
        let dr = (next_j - j) as u64;
        let kind = match (dl > 0, dr > 0) {
            (false, true) => DiffKind::Inserted,
            (true, false) => DiffKind::Deleted,
            _ => DiffKind::Modified,
        };

        if dl > 0 || dr > 0 {
            differing_bytes = differing_bytes.saturating_add(dl.max(dr));
            push_hunk(
                &mut hunks,
                max_hunks,
                &mut truncated,
                DiffHunk {
                    left_offset: (prefix + i) as u64,
                    left_len: dl,
                    right_offset: (prefix + j) as u64,
                    right_len: dr,
                    kind,
                },
            );
        }

        i = next_i;
        j = next_j;
    }

    on_progress(DiffProgress {
        scanned_bytes: total_bytes,
        total_bytes,
        hunk_count: hunks.len(),
    });

    Ok(DiffResult {
        mode_used: DiffMode::Structural,
        left_len,
        right_len,
        hunks,
        differing_bytes,
        truncated,
    })
}

fn read_all_bounded(source: &dyn ByteSource, cancel: &AtomicBool) -> Result<Vec<u8>, CoreError> {
    let total = usize::try_from(source.len()).map_err(|_| {
        CoreError::PatchError("file too large for in-memory structural diff".to_owned())
    })?;
    let mut out = vec![0u8; total];
    let mut off = 0usize;
    while off < total {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let end = (off + DIFF_CHUNK_BYTES).min(total);
        let n = read_chunk(source, off as u64, &mut out[off..end])?;
        if n == 0 {
            out.truncate(off);
            break;
        }
        off += n;
    }
    Ok(out)
}

fn build_anchors(b: &[u8]) -> HashMap<u64, Vec<usize>> {
    let mut map: HashMap<u64, Vec<usize>> = HashMap::new();
    let stride = (b.len() / 65_536).max(1);
    let last = b.len().saturating_sub(8);
    let mut pos = 0usize;
    while pos <= last {
        let key = u64::from_le_bytes(b[pos..pos + 8].try_into().expect("8 bytes"));
        let entry = map.entry(key).or_default();
        if entry.len() < MAX_ANCHOR_POSITIONS_PER_KEY {
            entry.push(pos);
        }
        pos += stride;
    }
    map
}

fn find_resync(
    a: &[u8],
    b: &[u8],
    i: usize,
    j: usize,
    anchors: &HashMap<u64, Vec<usize>>,
) -> (usize, usize) {
    if i >= a.len() || j >= b.len() {
        return (a.len(), b.len());
    }

    // 1. Local search for pure insert, pure delete, or small replacement (>= 4B match).
    let rem_a = a.len() - i;
    let rem_b = b.len() - j;
    let max_d = 64usize;
    let mut best_local: Option<(usize, usize, usize)> = None;

    // Pure insertion in b
    for db in 1..=max_d.min(rem_b) {
        if has_resync_match(a, i, b, j + db) {
            best_local = Some((db, i, j + db));
            break;
        }
    }

    // Pure deletion in a
    for da in 1..=max_d.min(rem_a) {
        if let Some((best_cost, _, _)) = best_local
            && da >= best_cost
        {
            break;
        }
        if has_resync_match(a, i + da, b, j) {
            best_local = Some((da, i + da, j));
            break;
        }
    }

    // Small local replacement (da > 0, db > 0)
    for da in 1..=16usize.min(rem_a) {
        if let Some((best_cost, _, _)) = best_local
            && da >= best_cost
        {
            break;
        }
        for db in 1..=16usize.min(rem_b) {
            let cost = da + db;
            if let Some((best_cost, _, _)) = best_local
                && cost >= best_cost
            {
                break;
            }
            if has_resync_match(a, i + da, b, j + db) {
                best_local = Some((cost, i + da, j + db));
                break;
            }
        }
    }

    if let Some((cost, ni, nj)) = best_local {
        if rem_a == rem_b {
            if ni == i && nj > j && has_resync_match(a, i + cost, b, nj) {
                return (i + cost, nj);
            }
            if nj == j && ni > i && has_resync_match(a, ni, b, j + cost) {
                return (ni, j + cost);
            }
        }
        return (ni, nj);
    }

    // 2. 8-byte anchor hash search across a wider lookahead.
    if !anchors.is_empty() && rem_a >= 8 && rem_b >= 8 {
        let mut best_anchor: Option<(usize, usize, usize)> = None;
        let max_off = rem_a.saturating_sub(8).min(4096);
        let mut off = 0usize;
        while off <= max_off {
            if let Some((best_cost, _, _)) = best_anchor
                && off >= best_cost.saturating_add(64)
            {
                break;
            }
            let cand_i = i + off;
            let key = u64::from_le_bytes(a[cand_i..cand_i + 8].try_into().expect("8 bytes"));
            if let Some(positions) = anchors.get(&key) {
                for &cand_j in positions {
                    if cand_j >= j && b[cand_j..cand_j + 8] == a[cand_i..cand_i + 8] {
                        let mut start_i = cand_i;
                        let mut start_j = cand_j;
                        while start_i > i && start_j > j && a[start_i - 1] == b[start_j - 1] {
                            start_i -= 1;
                            start_j -= 1;
                        }
                        let cost = (start_i - i) + (start_j - j);
                        let is_better = best_anchor.is_none_or(|(bc, _, _)| cost < bc);
                        if is_better {
                            best_anchor = Some((cost, start_i, start_j));
                        }
                        break;
                    }
                }
            }
            off += if off < 64 { 1 } else { 4 };
        }
        if let Some((_, ni, nj)) = best_anchor {
            return (ni, nj);
        }
    }

    (a.len(), b.len())
}

fn has_resync_match(a: &[u8], i: usize, b: &[u8], j: usize) -> bool {
    let rem_a = a.len().saturating_sub(i);
    let rem_b = b.len().saturating_sub(j);
    let min_rem = rem_a.min(rem_b);
    if min_rem >= 4 {
        a[i..i + 4] == b[j..j + 4]
    } else if rem_a == rem_b && min_rem > 0 {
        a[i..] == b[j..]
    } else {
        false
    }
}
