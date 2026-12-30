use std::cmp::Reverse;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::{ByteSource, CoreError};

const DIFF_CHUNK_BYTES: usize = 256 * 1024;
const DEFAULT_MAX_HUNKS: usize = 100_000;
const DEFAULT_STRUCTURAL_MAX_BYTES: u64 = 4 * 1024 * 1024;
/// Length of the byte groups that are looked up to find a match further away.
const ANCHOR_BYTES: usize = 8;
/// Longer data is indexed at evenly spaced positions only, between this many and twice as many.
const MIN_ANCHOR_POSITIONS: usize = 65_536;
/// Groups that occur more often, such as zeros, do not tell which parts of two files belong
/// together, and following all of them would take quadratic time.
const MAX_ANCHOR_POSITIONS_PER_KEY: usize = 4;
/// Limit on the common blocks to line up, which takes quadratic time.
const MAX_COMMON_BLOCKS: usize = 2048;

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
    /// Anchor-assisted insert/delete/replace diff for bounded binary sizes. Swapping the two
    /// sides gives the same hunks, mirrored.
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
        let nl = left.read_chunk(offset, &mut buf_l[..want])?;
        let nr = right.read_chunk(offset, &mut buf_r[..want])?;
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

    let prefix = common_prefix(&left_bytes, &right_bytes);
    let suffix = common_suffix(&left_bytes[prefix..], &right_bytes[prefix..]);
    let left_rest = &left_bytes[prefix..left_bytes.len() - suffix];
    let right_rest = &right_bytes[prefix..right_bytes.len() - suffix];

    // The search does not treat its two sides alike. As the shorter one always comes first,
    // swapping the files only mirrors the hunks.
    let swapped = (left_rest.len(), left_rest) > (right_rest.len(), right_rest);
    let (a, b) = if swapped {
        (right_rest, left_rest)
    } else {
        (left_rest, right_rest)
    };
    let to_hunk = |range_a: Range<usize>, range_b: Range<usize>| {
        let (left, right) = if swapped {
            (range_b, range_a)
        } else {
            (range_a, range_b)
        };
        DiffHunk {
            left_offset: (prefix + left.start) as u64,
            left_len: left.len() as u64,
            right_offset: (prefix + right.start) as u64,
            right_len: right.len() as u64,
            kind: match (left.is_empty(), right.is_empty()) {
                (true, false) => DiffKind::Inserted,
                (false, true) => DiffKind::Deleted,
                _ => DiffKind::Modified,
            },
        }
    };

    let mut hunks = Vec::new();
    let mut differing_bytes = 0u64;
    let mut truncated = false;
    let mut steps = 0usize;

    for (gap_a, gap_b) in find_gaps(a, b, cancel)? {
        let (start_a, start_b) = (gap_a.start, gap_b.start);
        let (a, b) = (&a[gap_a], &b[gap_b]);
        let gap_bytes = a.len().max(b.len()) as u64;
        let hunks_before = hunks.len();
        let differing_before = differing_bytes;
        let truncated_before = truncated;
        let mut anchors = None;
        let mut i = 0usize;
        let mut j = 0usize;

        // Chance matches in unrelated data can cost more than replacing the whole gap.
        while (i < a.len() || j < b.len()) && differing_bytes - differing_before <= gap_bytes {
            steps += 1;
            if steps.is_multiple_of(1024) {
                if cancel.load(Ordering::Relaxed) {
                    return Err(CoreError::Cancelled);
                }
                let cur_scanned = (prefix + (start_a + i).max(start_b + j)) as u64;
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

            let (next_i, next_j) = find_resync(a, b, i, j, &mut anchors, cancel)?;
            differing_bytes += (next_i - i).max(next_j - j) as u64;
            push_hunk(
                &mut hunks,
                max_hunks,
                &mut truncated,
                to_hunk(start_a + i..start_a + next_i, start_b + j..start_b + next_j),
            );
            i = next_i;
            j = next_j;
        }

        if differing_bytes - differing_before > gap_bytes {
            hunks.truncate(hunks_before);
            differing_bytes = differing_before + gap_bytes;
            truncated = truncated_before;
            push_hunk(
                &mut hunks,
                max_hunks,
                &mut truncated,
                to_hunk(start_a..start_a + a.len(), start_b..start_b + b.len()),
            );
        }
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
        let n = source.read_chunk(off as u64, &mut out[off..end])?;
        if n == 0 {
            out.truncate(off);
            break;
        }
        off += n;
    }
    Ok(out)
}

fn common_prefix(a: &[u8], b: &[u8]) -> usize {
    a.iter().zip(b).take_while(|(x, y)| x == y).count()
}

fn common_suffix(a: &[u8], b: &[u8]) -> usize {
    a.iter()
        .rev()
        .zip(b.iter().rev())
        .take_while(|(x, y)| x == y)
        .count()
}

/// Index of the positions at which groups of [`ANCHOR_BYTES`] bytes occur.
struct Anchors {
    /// Hash and position of each group, sorted.
    entries: Vec<(u64, usize)>,
    /// One bit for each value of the leading bits of a hash, set if an entry has them. It answers
    /// most lookups of bytes that are not in the index.
    filter: Vec<u64>,
    filter_shift: u32,
}

impl Anchors {
    /// Indexes `bytes` from `start` on, without the groups that occur more than `max_per_key`
    /// times.
    fn new(bytes: &[u8], start: usize, max_per_key: usize) -> Self {
        let stride = ((bytes.len() - start) / MIN_ANCHOR_POSITIONS).max(1);
        let mut all: Vec<(u64, usize)> = bytes
            .windows(ANCHOR_BYTES)
            .enumerate()
            .skip(start)
            .step_by(stride)
            .map(|(pos, group)| (anchor_hash(group), pos))
            .collect();
        all.sort_unstable();
        let entries: Vec<(u64, usize)> = all
            .chunk_by(|x, y| x.0 == y.0)
            .filter(|same| same.len() <= max_per_key)
            .flatten()
            .copied()
            .collect();

        // 64 bits per entry, so that few other groups get past the filter.
        let mut filter = vec![0u64; entries.len().next_power_of_two()];
        let filter_shift = u64::BITS - (filter.len() * 64).trailing_zeros();
        for (hash, _) in &entries {
            let bit = (hash >> filter_shift) as usize;
            filter[bit / 64] |= 1 << (bit % 64);
        }
        Self {
            entries,
            filter,
            filter_shift,
        }
    }

    /// Returns the positions of `group` from `start` on, in ascending order.
    fn positions(&self, group: &[u8], start: usize) -> impl Iterator<Item = usize> {
        let hash = anchor_hash(group);
        let bit = (hash >> self.filter_shift) as usize;
        let first = if self.filter[bit / 64] & (1 << (bit % 64)) == 0 {
            self.entries.len()
        } else {
            self.entries.partition_point(|&entry| entry < (hash, start))
        };
        self.entries[first..]
            .iter()
            .take_while(move |entry| entry.0 == hash)
            .map(|entry| entry.1)
    }
}

/// Different groups never have the same hash, because multiplying by an odd number is reversible.
fn anchor_hash(group: &[u8]) -> u64 {
    u64::from_le_bytes(group.try_into().expect("8 bytes")).wrapping_mul(0x9E37_79B9_7F4A_7C15)
}

/// What lies between two common blocks in `a` and in `b`.
type Gap = (Range<usize>, Range<usize>);

/// `len` equal bytes at `i` in `a` and at `j` in `b`.
#[derive(Clone, Copy)]
struct Block {
    i: usize,
    j: usize,
    len: usize,
}

impl Block {
    /// Returns the gap to a `later` block. If the two overlap on either side, the later one is cut
    /// at its start, and `None` means that nothing would remain of it.
    fn gap_to(self, later: Self) -> Option<Gap> {
        let (i, j) = (self.i + self.len, self.j + self.len);
        let cut = i.saturating_sub(later.i).max(j.saturating_sub(later.j));
        (cut == 0 || cut < later.len).then(|| (i..later.i + cut, j..later.j + cut))
    }
}

/// Finds the ranges of `a` and `b` that differ, which are those between long common blocks.
///
/// The blocks are chosen together, so that the ranges between them are as short as possible.
/// Taking the next match each time instead can follow a short one past most of the common bytes.
fn find_gaps(a: &[u8], b: &[u8], cancel: &AtomicBool) -> Result<Vec<Gap>, CoreError> {
    let mut blocks = common_blocks(a, b, cancel)?;
    for (i, j) in [(0, 0), (a.len(), b.len())] {
        blocks.push(Block { i, j, len: 0 });
    }
    blocks.sort_unstable_by_key(|block| (block.i, block.j, block.len));

    // For each block: the fewest changed bytes up to it, and the block before it in that case.
    let mut best = vec![(0usize, 0usize)];
    for (k, &block) in blocks.iter().enumerate().skip(1) {
        let from_start = (block.i.max(block.j), 0);
        let shortest = (1..k)
            .filter_map(|prev| {
                let (gap_a, gap_b) = blocks[prev].gap_to(block)?;
                Some((best[prev].0 + gap_a.len().max(gap_b.len()), prev))
            })
            .fold(from_start, Ord::min);
        best.push(shortest);
    }

    let mut gaps = Vec::new();
    let mut k = blocks.len() - 1;
    while k > 0 {
        let prev = best[k].1;
        if let Some((gap_a, gap_b)) = blocks[prev].gap_to(blocks[k]) {
            let suffix = common_suffix(&a[gap_a.clone()], &b[gap_b.clone()]);
            gaps.push((
                gap_a.start..gap_a.end - suffix,
                gap_b.start..gap_b.end - suffix,
            ));
        }
        k = prev;
    }
    gaps.reverse();
    Ok(gaps)
}

/// Finds the longest blocks that `a` and `b` have in common, at most [`MAX_COMMON_BLOCKS`].
fn common_blocks(a: &[u8], b: &[u8], cancel: &AtomicBool) -> Result<Vec<Block>, CoreError> {
    let anchors = Anchors::new(b, 0, MAX_ANCHOR_POSITIONS_PER_KEY);
    let mut blocks = Vec::new();
    let mut i = 0usize;
    while let Some(group) = a.get(i..i + ANCHOR_BYTES) {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let mut next_i = i + 1;
        for j in anchors.positions(group, 0) {
            let len = common_prefix(&a[i..], &b[j..]);
            blocks.push(Block { i, j, len });
            next_i = next_i.max(i + len + 1 - ANCHOR_BYTES);
        }
        if blocks.len() >= 4 * MAX_COMMON_BLOCKS {
            keep_longest(&mut blocks);
        }
        i = next_i;
    }
    keep_longest(&mut blocks);
    Ok(blocks)
}

fn keep_longest(blocks: &mut Vec<Block>) {
    if blocks.len() > MAX_COMMON_BLOCKS {
        blocks.select_nth_unstable_by_key(MAX_COMMON_BLOCKS, |block| {
            (Reverse(block.len), block.i, block.j)
        });
        blocks.truncate(MAX_COMMON_BLOCKS);
    }
}

/// Finds where `a` from `i` on and `b` from `j` on agree again, or returns the ends of both.
/// `anchors` is the index of the rest of `b`, which is only built when it is needed.
fn find_resync(
    a: &[u8],
    b: &[u8],
    i: usize,
    j: usize,
    anchors: &mut Option<Anchors>,
    cancel: &AtomicBool,
) -> Result<(usize, usize), CoreError> {
    if i >= a.len() || j >= b.len() {
        return Ok((a.len(), b.len()));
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

    // 2. 8-byte anchor search in the rest of both sides.
    let (mut next_i, mut next_j) = match best_local {
        Some((_, next_i, next_j)) => (next_i, next_j),
        None if rem_a.min(rem_b) < ANCHOR_BYTES => (a.len(), b.len()),
        None => {
            let anchors = anchors.get_or_insert_with(|| Anchors::new(b, j, usize::MAX));
            find_nearest_anchor(a, b, i, j, anchors, cancel)?
        }
    };

    // 3. In repeated bytes, such as a blank area, the nearest match often shifts one side although
    // bytes were only overwritten. If the rests then differ in length, try to skip the difference
    // right away, which costs less than skipping it later.
    let (rest_a, rest_b) = (a.len() - next_i, b.len() - next_j);
    let even_i = next_i + rest_a.saturating_sub(rest_b);
    let even_j = next_j + rest_b.saturating_sub(rest_a);
    let cost = (next_i - i).max(next_j - j) + rest_a.abs_diff(rest_b);
    if (even_i - i).max(even_j - j) < cost && has_resync_match(a, even_i, b, even_j) {
        (next_i, next_j) = (even_i, even_j);
    }

    // An anchor need not be at the start of the match, because not all of them are indexed.
    let back = common_suffix(&a[i..next_i], &b[j..next_j]);
    Ok((next_i - back, next_j - back))
}

/// Finds the anchor that skips the fewest bytes of both sides, or returns the ends of both.
///
/// This looks at no more offsets than it skips bytes, so the time for a gap is linear in its
/// length.
fn find_nearest_anchor(
    a: &[u8],
    b: &[u8],
    i: usize,
    j: usize,
    anchors: &Anchors,
    cancel: &AtomicBool,
) -> Result<(usize, usize), CoreError> {
    let mut best = (a.len(), b.len());
    let mut best_cost = usize::MAX;
    for (off, group) in a[i..].windows(ANCHOR_BYTES).enumerate() {
        if off >= best_cost {
            break;
        }
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        if let Some(cand_j) = anchors.positions(group, j).next()
            && off + (cand_j - j) < best_cost
        {
            best_cost = off + (cand_j - j);
            best = (i + off, cand_j);
        }
    }
    Ok(best)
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
