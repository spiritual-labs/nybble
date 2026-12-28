use std::fmt;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};

use memchr::memmem;

use crate::regex::{CompiledRegex, MAX_REGEX_MATCH_BYTES};
use crate::{ByteSource, CoreError, DataInspector, Endianness, InspectorField};

const SEARCH_CHUNK_BYTES: usize = 1024 * 1024;

/// How many matches [`for_each_match`] collects before it hands them on.
#[cfg(not(test))]
const MATCH_BATCH: usize = 1024 * 1024;
#[cfg(test)]
const MATCH_BATCH: usize = 3;

/// Single byte predicate with a bitmask (`(byte & mask) == (value & mask)`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MaskedByte {
    /// Expected bit values where `mask` has `1` bits.
    pub value: u8,
    /// Bitmask selecting significant bits (`0xFF` = exact byte, `0x00` = `??` wildcard).
    pub mask: u8,
}

impl MaskedByte {
    /// Matches an exact byte value (`mask = 0xFF`).
    pub const fn exact(value: u8) -> Self {
        Self { value, mask: 0xFF }
    }

    /// Matches any byte (`??`, `mask = 0x00`).
    pub const fn any() -> Self {
        Self { value: 0, mask: 0 }
    }

    /// Returns `true` if `byte` satisfies this byte/nibble mask.
    #[inline]
    pub const fn matches(self, byte: u8) -> bool {
        (byte & self.mask) == (self.value & self.mask)
    }
}

/// Query supported by streaming search.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SearchQuery {
    /// Exact sequence of bytes.
    Bytes(Vec<u8>),
    /// Sequence of nibble/byte-masked predicates (supports `??` or `?` wildcards).
    MaskedBytes(Vec<MaskedByte>),
    /// UTF-8 / ASCII text query.
    Utf8 {
        /// Text to search for.
        text: String,
        /// Whether ASCII/Unicode case should match strictly.
        case_sensitive: bool,
    },
    /// UTF-16 text query in little- or big-endian byte order.
    Utf16 {
        /// Text to search for.
        text: String,
        /// Byte order of UTF-16 code units.
        endian: Endianness,
        /// Whether case should match strictly.
        case_sensitive: bool,
    },
    /// Linear-time byte/ASCII regular expression query.
    Regex {
        /// Regex pattern string.
        pattern: String,
        /// Whether ASCII alphabetic characters match case-sensitively.
        case_sensitive: bool,
    },
}

/// Byte offset and matched length returned by streaming search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchMatch {
    /// Byte offset where the match begins.
    pub offset: u64,
    /// Matched byte length (variable for [`SearchQuery::Regex`]).
    pub len: usize,
}

/// Matches of the same length that do not overlap, in ascending order.
///
/// Adjacent matches are stored as one run, so the millions of matches that fill a blank area
/// take up no more memory than a single match.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MatchRuns {
    match_len: u64,
    runs: Vec<Range<u64>>,
}

impl MatchRuns {
    /// Adds `hit`, or ignores it if it starts before the end of the match added last. Returns
    /// `false`, and adds nothing, if `hit` is empty or not as long as the matches added before.
    pub fn push(&mut self, hit: SearchMatch) -> bool {
        let len = hit.len as u64;
        let Some(end) = hit.offset.checked_add(len).filter(|&end| end > hit.offset) else {
            return false;
        };
        match self.runs.last_mut() {
            Some(_) if len != self.match_len => return false,
            Some(run) if hit.offset < run.end => {}
            Some(run) if hit.offset == run.end => run.end = end,
            _ => {
                self.match_len = len;
                self.runs.push(hit.offset..end);
            }
        }
        true
    }

    /// Length of each match in bytes, or `0` without any matches.
    pub fn match_len(&self) -> u64 {
        self.match_len
    }

    /// Ranges of adjacent matches, each a multiple of [`MatchRuns::match_len`] long.
    pub fn runs(&self) -> &[Range<u64>] {
        &self.runs
    }

    /// Number of bytes that all matches cover.
    pub fn byte_len(&self) -> u64 {
        self.runs.iter().map(|run| run.end - run.start).sum()
    }

    /// Number of matches.
    pub fn count(&self) -> u64 {
        self.byte_len().checked_div(self.match_len).unwrap_or(0)
    }
}

impl SearchQuery {
    /// Nominal byte length of the match highlight in the hex/ASCII viewport.
    ///
    /// For [`SearchQuery::Regex`], actual match lengths vary per hit; use
    /// [`search_next_match`], [`search_prev_match`], or [`search_all_matches`]
    /// to obtain the exact [`SearchMatch::len`].
    pub fn match_byte_len(&self) -> usize {
        match self {
            Self::Bytes(b) => b.len(),
            Self::MaskedBytes(m) => m.len(),
            Self::Utf8 { text, .. } => text.len(),
            Self::Utf16 { text, .. } => text.encode_utf16().count() * 2,
            Self::Regex { .. } => 1,
        }
    }
}

/// Typed scalar formats supported by typed numeric search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TypedSearchKind {
    U16,
    I16,
    U32,
    I32,
    U64,
    I64,
    F16,
    F32,
    F64,
}

impl TypedSearchKind {
    /// Ordered list of numeric search types.
    pub const ALL: &'static [Self] = &[
        Self::U16,
        Self::I16,
        Self::U32,
        Self::I32,
        Self::U64,
        Self::I64,
        Self::F16,
        Self::F32,
        Self::F64,
    ];

    /// Compact label for UI selectors.
    pub fn label(self) -> &'static str {
        self.to_inspector_field().label()
    }

    /// Corresponding [`InspectorField`].
    pub fn to_inspector_field(self) -> InspectorField {
        match self {
            Self::U16 => InspectorField::U16,
            Self::I16 => InspectorField::I16,
            Self::U32 => InspectorField::U32,
            Self::I32 => InspectorField::I32,
            Self::U64 => InspectorField::U64,
            Self::I64 => InspectorField::I64,
            Self::F16 => InspectorField::F16,
            Self::F32 => InspectorField::F32,
            Self::F64 => InspectorField::F64,
        }
    }
}

impl fmt::Display for TypedSearchKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// Encodes a numeric/float search expression according to `kind` and `endian`.
pub fn parse_typed_search_bytes(
    kind: TypedSearchKind,
    input: &str,
    endian: Endianness,
) -> Result<Vec<u8>, CoreError> {
    DataInspector::encode(kind.to_inspector_field(), input, endian)
}

/// Progress notification emitted during streaming search.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SearchProgress {
    /// Bytes scanned from `start_offset`.
    pub scanned_bytes: u64,
    /// Total bytes between `start_offset` and EOF.
    pub total_bytes: u64,
}

/// Parses a user-entered hex byte sequence such as `"89 50 4E 47"`, `"89504e47"`,
/// or `"0x89 0x50"`.
pub fn parse_hex_pattern(input: &str) -> Result<Vec<u8>, CoreError> {
    let mut hex_digits = String::with_capacity(input.len());
    for token in
        input.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '{' | '}' | '[' | ']'))
    {
        if token.is_empty() {
            continue;
        }
        let (had_prefix, cleaned) = match token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
        {
            Some(rest) => (true, rest),
            None => (false, token),
        };
        if had_prefix && cleaned.is_empty() {
            return Err(CoreError::InvalidHexPattern(
                "incomplete '0x' hex token".to_owned(),
            ));
        }
        for ch in cleaned.chars() {
            if !ch.is_ascii_hexdigit() {
                return Err(CoreError::InvalidHexPattern(format!(
                    "unexpected character '{ch}'"
                )));
            }
        }
        if had_prefix && cleaned.len() == 1 {
            hex_digits.push('0');
        }
        hex_digits.push_str(cleaned);
    }

    if hex_digits.is_empty() {
        return Err(CoreError::InvalidHexPattern(
            "pattern must contain at least one byte".to_owned(),
        ));
    }
    if !hex_digits.len().is_multiple_of(2) {
        return Err(CoreError::InvalidHexPattern(
            "odd number of hex nibbles".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity(hex_digits.len() / 2);
    for pair in hex_digits.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).expect("ASCII hex digits");
        let byte =
            u8::from_str_radix(s, 16).map_err(|e| CoreError::InvalidHexPattern(e.to_string()))?;
        out.push(byte);
    }
    Ok(out)
}

/// Parses a hex pattern that may include `?` / `*` nibble wildcards (e.g. `"89 50 ?? 47"` or `"4? 50"`).
pub fn parse_hex_wildcard_pattern(input: &str) -> Result<Vec<MaskedByte>, CoreError> {
    let mut nibbles: Vec<Option<u8>> = Vec::with_capacity(input.len());
    for token in
        input.split(|c: char| c.is_whitespace() || matches!(c, ',' | ';' | '{' | '}' | '[' | ']'))
    {
        if token.is_empty() {
            continue;
        }
        let (had_prefix, cleaned) = match token
            .strip_prefix("0x")
            .or_else(|| token.strip_prefix("0X"))
        {
            Some(rest) => (true, rest),
            None => (false, token),
        };
        if had_prefix && cleaned.is_empty() {
            return Err(CoreError::InvalidHexPattern(
                "incomplete '0x' hex token".to_owned(),
            ));
        }
        let mut tok_nibbles = Vec::with_capacity(cleaned.len() + 1);
        for ch in cleaned.chars() {
            if matches!(ch, '?' | '*') {
                tok_nibbles.push(None);
            } else if let Some(d) = ch.to_digit(16) {
                tok_nibbles.push(Some(d as u8));
            } else {
                return Err(CoreError::InvalidHexPattern(format!(
                    "unexpected character '{ch}'"
                )));
            }
        }
        if had_prefix && tok_nibbles.len() == 1 {
            nibbles.push(Some(0));
        }
        nibbles.extend(tok_nibbles);
    }

    if nibbles.is_empty() {
        return Err(CoreError::InvalidHexPattern(
            "pattern must contain at least one byte".to_owned(),
        ));
    }
    if !nibbles.len().is_multiple_of(2) {
        return Err(CoreError::InvalidHexPattern(
            "odd number of hex nibbles".to_owned(),
        ));
    }

    let mut out = Vec::with_capacity(nibbles.len() / 2);
    for pair in nibbles.as_chunks::<2>().0 {
        let mut value = 0u8;
        let mut mask = 0u8;
        if let Some(hi) = pair[0] {
            value |= hi << 4;
            mask |= 0xF0;
        }
        if let Some(lo) = pair[1] {
            value |= lo;
            mask |= 0x0F;
        }
        out.push(MaskedByte { value, mask });
    }
    Ok(out)
}

/// Searches `source` starting at `start_offset` for the next occurrence of `query`,
/// returning both the match offset and its matched byte length.
pub fn search_next_match(
    source: &dyn ByteSource,
    query: &SearchQuery,
    start_offset: u64,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SearchProgress),
) -> Result<Option<SearchMatch>, CoreError> {
    if let SearchQuery::Regex {
        pattern,
        case_sensitive,
    } = query
    {
        let compiled = CompiledRegex::compile(pattern, *case_sensitive)?;
        let mut hits = search_regex_forward(
            source,
            &compiled,
            start_offset,
            Some(1),
            cancel,
            &mut on_progress,
        )?;
        return Ok(hits.pop());
    }
    let len = query.match_byte_len();
    search_next_non_regex(source, query, start_offset, cancel, on_progress)
        .map(|opt| opt.map(|offset| SearchMatch { offset, len }))
}

/// Searches `source` starting at `start_offset` for the next occurrence of `query`.
///
/// Streams in 1 MiB chunks with `(needle.len() - 1)` byte overlap across boundaries,
/// allowing cancellation at chunk granularity via `cancel`.
pub fn search_next(
    source: &dyn ByteSource,
    query: &SearchQuery,
    start_offset: u64,
    cancel: &AtomicBool,
    on_progress: impl FnMut(SearchProgress),
) -> Result<Option<u64>, CoreError> {
    search_next_match(source, query, start_offset, cancel, on_progress).map(|m| m.map(|h| h.offset))
}

fn search_next_non_regex(
    source: &dyn ByteSource,
    query: &SearchQuery,
    start_offset: u64,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SearchProgress),
) -> Result<Option<u64>, CoreError> {
    let total_len = source.len();
    if start_offset >= total_len {
        return Ok(None);
    }

    match query {
        SearchQuery::Bytes(needle) => search_bytes_first(
            source,
            needle,
            false,
            start_offset,
            cancel,
            &mut on_progress,
        ),
        SearchQuery::MaskedBytes(pattern) => {
            if pattern.iter().all(|m| m.mask == 0xFF) {
                let exact: Vec<u8> = pattern.iter().map(|m| m.value).collect();
                search_bytes_first(
                    source,
                    &exact,
                    false,
                    start_offset,
                    cancel,
                    &mut on_progress,
                )
            } else {
                let mut matches = search_masked_all(
                    source,
                    pattern,
                    start_offset,
                    HitLimits::FIRST,
                    cancel,
                    &mut on_progress,
                )?;
                Ok(matches.pop())
            }
        }
        SearchQuery::Utf8 {
            text,
            case_sensitive,
        } => {
            if text.is_empty() {
                return Ok(None);
            }
            if *case_sensitive {
                search_bytes_first(
                    source,
                    text.as_bytes(),
                    false,
                    start_offset,
                    cancel,
                    &mut on_progress,
                )
            } else if text.is_ascii() {
                let lower: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();
                search_bytes_first(source, &lower, true, start_offset, cancel, &mut on_progress)
            } else {
                search_unicode_case_insensitive(
                    source,
                    text,
                    start_offset,
                    None,
                    HitLimits::FIRST,
                    cancel,
                    &mut on_progress,
                )
                .map(|v| v.into_iter().next())
            }
        }
        SearchQuery::Utf16 {
            text,
            endian,
            case_sensitive,
        } => {
            if text.is_empty() {
                return Ok(None);
            }
            if *case_sensitive {
                let needle = encode_utf16_bytes(text, *endian);
                search_bytes_first(
                    source,
                    &needle,
                    false,
                    start_offset,
                    cancel,
                    &mut on_progress,
                )
            } else {
                let mut matches = search_utf16_case_insensitive(
                    source,
                    text,
                    *endian,
                    start_offset,
                    HitLimits::FIRST,
                    cancel,
                    &mut on_progress,
                )?;
                Ok(matches.pop())
            }
        }
        SearchQuery::Regex { .. } => unreachable!("handled by search_next_match"),
    }
}

/// Searches `source` backwards for the latest match starting strictly before `before_offset`,
/// returning both the match offset and its matched byte length.
pub fn search_prev_match(
    source: &dyn ByteSource,
    query: &SearchQuery,
    before_offset: u64,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SearchProgress),
) -> Result<Option<SearchMatch>, CoreError> {
    if let SearchQuery::Regex {
        pattern,
        case_sensitive,
    } = query
    {
        let compiled = CompiledRegex::compile(pattern, *case_sensitive)?;
        return search_regex_prev(source, &compiled, before_offset, cancel, &mut on_progress);
    }
    let len = query.match_byte_len();
    search_prev_non_regex(source, query, before_offset, cancel, on_progress)
        .map(|opt| opt.map(|offset| SearchMatch { offset, len }))
}

/// Searches `source` backwards for the latest match starting strictly before `before_offset`.
///
/// Streams backwards in 1 MiB chunks with `(needle.len() - 1)` overlap across boundaries,
/// allowing cancellation at chunk granularity via `cancel`.
pub fn search_prev(
    source: &dyn ByteSource,
    query: &SearchQuery,
    before_offset: u64,
    cancel: &AtomicBool,
    on_progress: impl FnMut(SearchProgress),
) -> Result<Option<u64>, CoreError> {
    search_prev_match(source, query, before_offset, cancel, on_progress)
        .map(|m| m.map(|h| h.offset))
}

fn search_prev_non_regex(
    source: &dyn ByteSource,
    query: &SearchQuery,
    before_offset: u64,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SearchProgress),
) -> Result<Option<u64>, CoreError> {
    let total_len = source.len();
    let limit = before_offset.min(total_len);
    if limit == 0 {
        return Ok(None);
    }

    match query {
        SearchQuery::Bytes(needle) => {
            search_bytes_prev(source, needle, false, limit, cancel, &mut on_progress)
        }
        SearchQuery::MaskedBytes(pattern) => {
            if pattern.iter().all(|m| m.mask == 0xFF) {
                let exact: Vec<u8> = pattern.iter().map(|m| m.value).collect();
                search_bytes_prev(source, &exact, false, limit, cancel, &mut on_progress)
            } else {
                search_masked_prev(source, pattern, limit, cancel, &mut on_progress)
            }
        }
        SearchQuery::Utf8 {
            text,
            case_sensitive,
        } => {
            if text.is_empty() {
                return Ok(None);
            }
            if *case_sensitive {
                search_bytes_prev(
                    source,
                    text.as_bytes(),
                    false,
                    limit,
                    cancel,
                    &mut on_progress,
                )
            } else if text.is_ascii() {
                let lower: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();
                search_bytes_prev(source, &lower, true, limit, cancel, &mut on_progress)
            } else {
                let scan_end = limit
                    .saturating_add((text.chars().count().saturating_mul(4)) as u64)
                    .min(total_len);
                let all = search_unicode_case_insensitive(
                    source,
                    text,
                    0,
                    Some(scan_end),
                    HitLimits::ALL,
                    cancel,
                    &mut on_progress,
                )?;
                Ok(all.into_iter().rfind(|&off| off < limit))
            }
        }
        SearchQuery::Utf16 {
            text,
            endian,
            case_sensitive,
        } => {
            if text.is_empty() {
                return Ok(None);
            }
            if *case_sensitive {
                let needle = encode_utf16_bytes(text, *endian);
                search_bytes_prev(source, &needle, false, limit, cancel, &mut on_progress)
            } else {
                search_utf16_case_insensitive_prev(
                    source,
                    text,
                    *endian,
                    limit,
                    cancel,
                    &mut on_progress,
                )
            }
        }
        SearchQuery::Regex { .. } => unreachable!("handled by search_prev_match"),
    }
}

/// Which hits a search for several of them collects.
#[derive(Debug, Clone, Copy)]
struct HitLimits {
    /// Number of hits that ends the search.
    max_hits: usize,
    /// Least distance between the starts of two hits: `1` also collects hits that overlap, the
    /// length of a match only those that do not.
    spacing: usize,
}

impl HitLimits {
    const FIRST: Self = Self {
        max_hits: 1,
        spacing: 1,
    };
    const ALL: Self = Self {
        max_hits: usize::MAX,
        spacing: 1,
    };
}

/// Collects up to `max_matches` [`SearchMatch`] spans matching `query` starting at `start_offset`.
pub fn search_all_matches(
    source: &dyn ByteSource,
    query: &SearchQuery,
    start_offset: u64,
    max_matches: usize,
    cancel: &AtomicBool,
    on_progress: impl FnMut(SearchProgress),
) -> Result<Vec<SearchMatch>, CoreError> {
    let limits = HitLimits {
        max_hits: max_matches,
        ..HitLimits::ALL
    };
    search_matches(source, query, start_offset, limits, cancel, on_progress)
}

/// Calls `on_match` for the matches that Replace All changes: every match of `query` from the
/// start of `source` on, except those that overlap the match reported before. Ends early if
/// `on_match` returns `false`.
pub fn for_each_match(
    source: &dyn ByteSource,
    query: &SearchQuery,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SearchProgress),
    mut on_match: impl FnMut(SearchMatch) -> bool,
) -> Result<(), CoreError> {
    let limits = HitLimits {
        max_hits: MATCH_BATCH,
        spacing: query.match_byte_len(),
    };
    let mut start_offset = 0u64;
    loop {
        let on_batch_progress = |progress: SearchProgress| {
            on_progress(SearchProgress {
                scanned_bytes: start_offset + progress.scanned_bytes,
                total_bytes: source.len(),
            });
        };
        let hits = search_matches(
            source,
            query,
            start_offset,
            limits,
            cancel,
            on_batch_progress,
        )?;
        let is_last_batch = hits.len() < limits.max_hits;
        for hit in hits {
            if !on_match(hit) {
                return Ok(());
            }
            start_offset = hit.offset + hit.len as u64;
        }
        if is_last_batch {
            return Ok(());
        }
        // A batch that ends within one chunk, as in blank areas, reported no progress yet.
        on_progress(SearchProgress {
            scanned_bytes: start_offset.min(source.len()),
            total_bytes: source.len(),
        });
    }
}

fn search_matches(
    source: &dyn ByteSource,
    query: &SearchQuery,
    start_offset: u64,
    limits: HitLimits,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SearchProgress),
) -> Result<Vec<SearchMatch>, CoreError> {
    if let SearchQuery::Regex {
        pattern,
        case_sensitive,
    } = query
    {
        let compiled = CompiledRegex::compile(pattern, *case_sensitive)?;
        if limits.max_hits == 0 || start_offset >= source.len() {
            return Ok(Vec::new());
        }
        return search_regex_forward(
            source,
            &compiled,
            start_offset,
            Some(limits.max_hits),
            cancel,
            &mut on_progress,
        );
    }
    let len = query.match_byte_len();
    search_all_non_regex(source, query, start_offset, limits, cancel, on_progress).map(|offs| {
        offs.into_iter()
            .map(|offset| SearchMatch { offset, len })
            .collect()
    })
}

/// Collects up to `max_matches` offsets matching `query` starting at `start_offset`.
pub fn search_all(
    source: &dyn ByteSource,
    query: &SearchQuery,
    start_offset: u64,
    max_matches: usize,
    cancel: &AtomicBool,
    on_progress: impl FnMut(SearchProgress),
) -> Result<Vec<u64>, CoreError> {
    search_all_matches(
        source,
        query,
        start_offset,
        max_matches,
        cancel,
        on_progress,
    )
    .map(|hits| hits.into_iter().map(|m| m.offset).collect())
}

fn search_all_non_regex(
    source: &dyn ByteSource,
    query: &SearchQuery,
    start_offset: u64,
    limits: HitLimits,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SearchProgress),
) -> Result<Vec<u64>, CoreError> {
    let total_len = source.len();
    if start_offset >= total_len || limits.max_hits == 0 {
        return Ok(Vec::new());
    }

    match query {
        SearchQuery::Bytes(needle) => search_bytes_all(
            source,
            needle,
            false,
            start_offset,
            limits,
            cancel,
            &mut on_progress,
        ),
        SearchQuery::MaskedBytes(pattern) => {
            if pattern.iter().all(|m| m.mask == 0xFF) {
                let exact: Vec<u8> = pattern.iter().map(|m| m.value).collect();
                search_bytes_all(
                    source,
                    &exact,
                    false,
                    start_offset,
                    limits,
                    cancel,
                    &mut on_progress,
                )
            } else {
                search_masked_all(
                    source,
                    pattern,
                    start_offset,
                    limits,
                    cancel,
                    &mut on_progress,
                )
            }
        }
        SearchQuery::Utf8 {
            text,
            case_sensitive,
        } => {
            if text.is_empty() {
                return Ok(Vec::new());
            }
            if *case_sensitive {
                search_bytes_all(
                    source,
                    text.as_bytes(),
                    false,
                    start_offset,
                    limits,
                    cancel,
                    &mut on_progress,
                )
            } else if text.is_ascii() {
                let lower: Vec<u8> = text.bytes().map(|b| b.to_ascii_lowercase()).collect();
                search_bytes_all(
                    source,
                    &lower,
                    true,
                    start_offset,
                    limits,
                    cancel,
                    &mut on_progress,
                )
            } else {
                search_unicode_case_insensitive(
                    source,
                    text,
                    start_offset,
                    None,
                    limits,
                    cancel,
                    &mut on_progress,
                )
            }
        }
        SearchQuery::Utf16 {
            text,
            endian,
            case_sensitive,
        } => {
            if text.is_empty() {
                return Ok(Vec::new());
            }
            if *case_sensitive {
                let needle = encode_utf16_bytes(text, *endian);
                search_bytes_all(
                    source,
                    &needle,
                    false,
                    start_offset,
                    limits,
                    cancel,
                    &mut on_progress,
                )
            } else {
                search_utf16_case_insensitive(
                    source,
                    text,
                    *endian,
                    start_offset,
                    limits,
                    cancel,
                    &mut on_progress,
                )
            }
        }
        SearchQuery::Regex { .. } => unreachable!("handled by search_matches"),
    }
}

fn search_regex_forward(
    source: &dyn ByteSource,
    regex: &CompiledRegex,
    start_offset: u64,
    max_matches: Option<usize>,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(SearchProgress),
) -> Result<Vec<SearchMatch>, CoreError> {
    let total_len = source.len();
    if start_offset >= total_len || max_matches == Some(0) {
        return Ok(Vec::new());
    }

    let lookahead = MAX_REGEX_MATCH_BYTES;
    let total_scan = total_len.saturating_sub(start_offset);
    let mut read_buf = vec![0u8; SEARCH_CHUNK_BYTES];
    let mut window = Vec::with_capacity(SEARCH_CHUNK_BYTES + lookahead);
    let mut buf_offset = start_offset;
    let mut read_cursor = start_offset;
    let mut matches = Vec::new();

    while buf_offset < total_len {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }

        let target_len = SEARCH_CHUNK_BYTES + lookahead;
        while window.len() < target_len && read_cursor < total_len {
            let need = (target_len - window.len()).min(read_buf.len());
            let avail = (total_len - read_cursor).min(need as u64) as usize;
            let n = source.read_chunk(read_cursor, &mut read_buf[..avail])?;
            if n == 0 {
                read_cursor = total_len;
                break;
            }
            window.extend_from_slice(&read_buf[..n]);
            read_cursor += n as u64;
        }
        if window.is_empty() {
            break;
        }

        let at_eof = read_cursor >= total_len;
        let owned_end = if at_eof {
            window.len()
        } else {
            window.len().saturating_sub(lookahead)
        };

        let mut scan_idx = 0usize;
        while scan_idx < owned_end {
            if cancel.load(Ordering::Relaxed) {
                return Err(CoreError::Cancelled);
            }
            let Some((rel_start, match_len)) = regex.find_in_slice_from(&window, scan_idx) else {
                break;
            };
            if rel_start >= owned_end {
                break;
            }
            matches.push(SearchMatch {
                offset: buf_offset + rel_start as u64,
                len: match_len,
            });
            if max_matches.is_some_and(|m| matches.len() >= m) {
                return Ok(matches);
            }
            scan_idx = rel_start.saturating_add(match_len.max(1));
        }

        if at_eof {
            on_progress(SearchProgress {
                scanned_bytes: total_scan,
                total_bytes: total_scan,
            });
            break;
        }

        let advance = scan_idx.max(owned_end);
        if advance == 0 {
            break;
        }
        window.drain(..advance);
        buf_offset += advance as u64;
        on_progress(SearchProgress {
            scanned_bytes: (buf_offset - start_offset).min(total_scan),
            total_bytes: total_scan,
        });
    }

    Ok(matches)
}

fn search_regex_prev(
    source: &dyn ByteSource,
    regex: &CompiledRegex,
    before_offset: u64,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(SearchProgress),
) -> Result<Option<SearchMatch>, CoreError> {
    let total_len = source.len();
    let limit = before_offset.min(total_len);
    if limit == 0 {
        return Ok(None);
    }

    let lookahead = MAX_REGEX_MATCH_BYTES as u64;
    let mut chunk_end = limit;
    let mut window = Vec::with_capacity(SEARCH_CHUNK_BYTES + MAX_REGEX_MATCH_BYTES);

    while chunk_end > 0 {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let chunk_start = chunk_end.saturating_sub(SEARCH_CHUNK_BYTES as u64);
        let read_end = chunk_end.saturating_add(lookahead).min(total_len);
        let to_read = (read_end - chunk_start) as usize;
        window.resize(to_read, 0);
        let mut filled = 0usize;
        while filled < to_read {
            if cancel.load(Ordering::Relaxed) {
                return Err(CoreError::Cancelled);
            }
            let n = source.read_chunk(chunk_start + filled as u64, &mut window[filled..to_read])?;
            if n == 0 {
                break;
            }
            filled += n;
        }
        if filled == 0 {
            break;
        }
        window.truncate(filled);

        let owned_end = ((chunk_end - chunk_start) as usize).min(window.len());
        if let Some((rel_start, match_len)) =
            regex.find_last_in_slice_cancel(&window, owned_end, cancel)?
        {
            return Ok(Some(SearchMatch {
                offset: chunk_start + rel_start as u64,
                len: match_len,
            }));
        }

        on_progress(SearchProgress {
            scanned_bytes: limit - chunk_start,
            total_bytes: limit,
        });
        chunk_end = chunk_start;
    }

    Ok(None)
}

fn search_bytes_prev(
    source: &dyn ByteSource,
    needle: &[u8],
    ascii_lowercase: bool,
    before_offset: u64,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(SearchProgress),
) -> Result<Option<u64>, CoreError> {
    if needle.is_empty() || before_offset == 0 {
        return Ok(None);
    }
    let total_len = source.len();
    let needle_len = needle.len() as u64;
    if total_len < needle_len {
        return Ok(None);
    }

    let finder = memmem::FinderRev::new(needle);
    let overlap = needle.len().saturating_sub(1);
    let chunk_size = SEARCH_CHUNK_BYTES.max(needle.len() * 2);

    // Allow matches whose start < before_offset even if their tail extends past before_offset.
    let end_pos = before_offset
        .saturating_add(needle_len.saturating_sub(1))
        .min(total_len);
    let mut chunk_end = end_pos;
    let mut right_tail: Vec<u8> = Vec::with_capacity(overlap);
    let mut window: Vec<u8> = Vec::with_capacity(chunk_size + overlap);

    while chunk_end > 0 {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }

        let chunk_start = chunk_end.saturating_sub(chunk_size as u64);
        let to_read = (chunk_end - chunk_start) as usize;
        window.resize(to_read, 0);
        let n = source.read_chunk(chunk_start, &mut window[..to_read])?;
        if n == 0 {
            break;
        }
        window.truncate(n);
        if ascii_lowercase {
            window.make_ascii_lowercase();
        }
        window.extend_from_slice(&right_tail);

        let mut search_end = window.len();
        while let Some(rel) = finder.rfind(&window[..search_end]) {
            let abs = chunk_start + rel as u64;
            if abs < before_offset {
                return Ok(Some(abs));
            }
            search_end = rel + needle.len().saturating_sub(1);
            if search_end == 0 {
                break;
            }
        }

        on_progress(SearchProgress {
            scanned_bytes: end_pos - chunk_start,
            total_bytes: end_pos,
        });

        right_tail.clear();
        if overlap > 0 {
            let tail_len = window.len().min(overlap);
            right_tail.extend_from_slice(&window[..tail_len]);
        }
        chunk_end = chunk_start;
    }

    Ok(None)
}

fn search_bytes_first(
    source: &dyn ByteSource,
    needle: &[u8],
    ascii_lowercase: bool,
    start_offset: u64,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(SearchProgress),
) -> Result<Option<u64>, CoreError> {
    let mut matches = search_bytes_all(
        source,
        needle,
        ascii_lowercase,
        start_offset,
        HitLimits::FIRST,
        cancel,
        on_progress,
    )?;
    Ok(matches.pop())
}

fn search_bytes_all(
    source: &dyn ByteSource,
    needle: &[u8],
    ascii_lowercase: bool,
    start_offset: u64,
    limits: HitLimits,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(SearchProgress),
) -> Result<Vec<u64>, CoreError> {
    if needle.is_empty() || limits.max_hits == 0 {
        return Ok(Vec::new());
    }

    let total_len = source.len();
    let total_scan = total_len.saturating_sub(start_offset);
    if total_scan < needle.len() as u64 {
        return Ok(Vec::new());
    }

    let finder = memmem::Finder::new(needle);
    let overlap = needle.len().saturating_sub(1);
    let chunk_size = SEARCH_CHUNK_BYTES.max(needle.len() * 2);

    let mut window = Vec::with_capacity(overlap + chunk_size);
    let mut read_buf = vec![0u8; chunk_size];
    let mut cursor = start_offset;
    let mut matches = Vec::new();
    let mut next_start = start_offset;

    while cursor < total_len {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }

        let to_read = (total_len - cursor).min(chunk_size as u64) as usize;
        let n = source.read_chunk(cursor, &mut read_buf[..to_read])?;
        if n == 0 {
            break;
        }

        let prev_overlap_len = window.len();
        let window_start_offset = cursor - prev_overlap_len as u64;
        window.extend_from_slice(&read_buf[..n]);
        if ascii_lowercase {
            window[prev_overlap_len..].make_ascii_lowercase();
        }

        let mut search_pos = next_start.saturating_sub(window_start_offset) as usize;
        while let Some(rel) = finder.find(&window[search_pos..]) {
            let abs = window_start_offset + (search_pos + rel) as u64;
            matches.push(abs);
            if matches.len() >= limits.max_hits {
                return Ok(matches);
            }
            next_start = abs + limits.spacing as u64;
            search_pos += rel + limits.spacing;
        }

        cursor += n as u64;
        on_progress(SearchProgress {
            scanned_bytes: cursor - start_offset,
            total_bytes: total_scan,
        });

        if overlap == 0 {
            window.clear();
        } else if window.len() > overlap {
            let keep_from = window.len() - overlap;
            window.copy_within(keep_from.., 0);
            window.truncate(overlap);
        }
    }

    Ok(matches)
}

fn search_unicode_case_insensitive(
    source: &dyn ByteSource,
    needle: &str,
    start_offset: u64,
    end_limit: Option<u64>,
    limits: HitLimits,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(SearchProgress),
) -> Result<Vec<u64>, CoreError> {
    let needle_lower: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
    let effective_end = end_limit.unwrap_or_else(|| source.len()).min(source.len());
    let total_scan = effective_end.saturating_sub(start_offset);
    let overlap = needle.chars().count().saturating_mul(4).max(32);
    let chunk_size = SEARCH_CHUNK_BYTES;

    let mut window = Vec::with_capacity(overlap + chunk_size);
    let mut read_buf = vec![0u8; chunk_size];
    let mut cursor = start_offset;
    let mut matches = Vec::new();
    let mut next_start = start_offset;

    while cursor < effective_end {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }

        let to_read = (effective_end - cursor).min(chunk_size as u64) as usize;
        let n = source.read_chunk(cursor, &mut read_buf[..to_read])?;
        if n == 0 {
            break;
        }

        let window_start_offset = cursor - window.len() as u64;
        window.extend_from_slice(&read_buf[..n]);

        // Scan valid UTF-8 chunks inside `window`
        let mut idx = 0usize;
        while idx < window.len() {
            match std::str::from_utf8(&window[idx..]) {
                Ok(valid) => {
                    collect_str_matches(
                        valid,
                        window_start_offset + idx as u64,
                        &needle_lower,
                        limits,
                        &mut next_start,
                        &mut matches,
                    );
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        let valid = std::str::from_utf8(&window[idx..idx + valid_up_to])
                            .expect("valid UTF-8 prefix");
                        collect_str_matches(
                            valid,
                            window_start_offset + idx as u64,
                            &needle_lower,
                            limits,
                            &mut next_start,
                            &mut matches,
                        );
                    }
                    if let Some(err_len) = err.error_len() {
                        idx += valid_up_to + err_len;
                    } else {
                        // Incomplete UTF-8 sequence at end of chunk; keep for next iteration
                        break;
                    }
                }
            }
            if matches.len() >= limits.max_hits {
                return Ok(matches);
            }
        }

        if matches.len() >= limits.max_hits {
            return Ok(matches);
        }

        cursor += n as u64;
        on_progress(SearchProgress {
            scanned_bytes: cursor - start_offset,
            total_bytes: total_scan,
        });

        if window.len() > overlap {
            let keep_from = window.len() - overlap;
            window.copy_within(keep_from.., 0);
            window.truncate(overlap);
        }
    }

    Ok(matches)
}

fn longest_exact_anchor(pattern: &[MaskedByte]) -> Option<(usize, Vec<u8>)> {
    let mut best_start = 0usize;
    let mut best_len = 0usize;
    let mut cur_start = 0usize;
    let mut cur_len = 0usize;

    for (idx, m) in pattern.iter().enumerate() {
        if m.mask == 0xFF {
            if cur_len == 0 {
                cur_start = idx;
            }
            cur_len += 1;
            if cur_len > best_len {
                best_start = cur_start;
                best_len = cur_len;
            }
        } else {
            cur_len = 0;
        }
    }

    if best_len > 0 {
        let bytes = pattern[best_start..best_start + best_len]
            .iter()
            .map(|m| m.value)
            .collect();
        Some((best_start, bytes))
    } else {
        None
    }
}

#[inline]
fn matches_masked(slice: &[u8], pattern: &[MaskedByte]) -> bool {
    slice.len() == pattern.len() && slice.iter().zip(pattern.iter()).all(|(&b, m)| m.matches(b))
}

fn search_masked_all(
    source: &dyn ByteSource,
    pattern: &[MaskedByte],
    start_offset: u64,
    limits: HitLimits,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(SearchProgress),
) -> Result<Vec<u64>, CoreError> {
    if pattern.is_empty() || limits.max_hits == 0 {
        return Ok(Vec::new());
    }

    let total_len = source.len();
    let total_scan = total_len.saturating_sub(start_offset);
    if total_scan < pattern.len() as u64 {
        return Ok(Vec::new());
    }

    let anchor = longest_exact_anchor(pattern);
    let finder = anchor.as_ref().map(|(_, bytes)| memmem::Finder::new(bytes));
    let overlap = pattern.len().saturating_sub(1);
    let chunk_size = SEARCH_CHUNK_BYTES.max(pattern.len() * 2);

    let mut window = Vec::with_capacity(overlap + chunk_size);
    let mut read_buf = vec![0u8; chunk_size];
    let mut cursor = start_offset;
    let mut matches = Vec::new();
    let mut next_start = start_offset;

    while cursor < total_len {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }

        let to_read = (total_len - cursor).min(chunk_size as u64) as usize;
        let n = source.read_chunk(cursor, &mut read_buf[..to_read])?;
        if n == 0 {
            break;
        }

        let window_start_offset = cursor - window.len() as u64;
        window.extend_from_slice(&read_buf[..n]);

        if window.len() >= pattern.len() {
            let max_cand = window.len() - pattern.len();
            let mut cand_pos = next_start.saturating_sub(window_start_offset) as usize;
            if let (Some((anchor_off, anchor_bytes)), Some(anchor_finder)) = (&anchor, &finder) {
                let max_anchor_slice_end = max_cand + anchor_off + anchor_bytes.len();
                while cand_pos <= max_cand {
                    let slice_start = cand_pos + anchor_off;
                    if slice_start + anchor_bytes.len() > max_anchor_slice_end {
                        break;
                    }
                    let Some(rel) = anchor_finder.find(&window[slice_start..max_anchor_slice_end])
                    else {
                        break;
                    };
                    let cand = cand_pos + rel;
                    if cand <= max_cand
                        && matches_masked(&window[cand..cand + pattern.len()], pattern)
                    {
                        let abs = window_start_offset + cand as u64;
                        matches.push(abs);
                        if matches.len() >= limits.max_hits {
                            return Ok(matches);
                        }
                        next_start = abs + limits.spacing as u64;
                        cand_pos = cand + limits.spacing;
                    } else {
                        cand_pos = cand + 1;
                    }
                }
            } else {
                while cand_pos <= max_cand {
                    if matches_masked(&window[cand_pos..cand_pos + pattern.len()], pattern) {
                        let abs = window_start_offset + cand_pos as u64;
                        matches.push(abs);
                        if matches.len() >= limits.max_hits {
                            return Ok(matches);
                        }
                        next_start = abs + limits.spacing as u64;
                        cand_pos += limits.spacing;
                    } else {
                        cand_pos += 1;
                    }
                }
            }
        }

        cursor += n as u64;
        on_progress(SearchProgress {
            scanned_bytes: cursor - start_offset,
            total_bytes: total_scan,
        });

        if overlap == 0 {
            window.clear();
        } else if window.len() > overlap {
            let keep_from = window.len() - overlap;
            window.copy_within(keep_from.., 0);
            window.truncate(overlap);
        }
    }

    Ok(matches)
}

fn search_masked_prev(
    source: &dyn ByteSource,
    pattern: &[MaskedByte],
    before_offset: u64,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(SearchProgress),
) -> Result<Option<u64>, CoreError> {
    if pattern.is_empty() || before_offset == 0 {
        return Ok(None);
    }
    let total_len = source.len();
    let needle_len = pattern.len() as u64;
    if total_len < needle_len {
        return Ok(None);
    }

    let anchor = longest_exact_anchor(pattern);
    let finder = anchor
        .as_ref()
        .map(|(_, bytes)| memmem::FinderRev::new(bytes));
    let overlap = pattern.len().saturating_sub(1);
    let chunk_size = SEARCH_CHUNK_BYTES.max(pattern.len() * 2);

    let end_pos = before_offset
        .saturating_add(needle_len.saturating_sub(1))
        .min(total_len);
    let mut chunk_end = end_pos;
    let mut right_tail: Vec<u8> = Vec::with_capacity(overlap);
    let mut window: Vec<u8> = Vec::with_capacity(chunk_size + overlap);

    while chunk_end > 0 {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }

        let chunk_start = chunk_end.saturating_sub(chunk_size as u64);
        let to_read = (chunk_end - chunk_start) as usize;
        window.resize(to_read, 0);
        let n = source.read_chunk(chunk_start, &mut window[..to_read])?;
        if n == 0 {
            break;
        }
        window.truncate(n);
        window.extend_from_slice(&right_tail);

        if window.len() >= pattern.len() {
            let max_by_window = window.len() - pattern.len();
            let max_by_limit = before_offset.saturating_sub(chunk_start).saturating_sub(1);
            if chunk_start < before_offset {
                let max_cand =
                    max_by_window.min(usize::try_from(max_by_limit).unwrap_or(usize::MAX));
                if let (Some((anchor_off, anchor_bytes)), Some(anchor_finder)) = (&anchor, &finder)
                {
                    let mut search_end =
                        (max_cand + anchor_off + anchor_bytes.len()).min(window.len());
                    while search_end >= anchor_off + anchor_bytes.len() {
                        let Some(rel) = anchor_finder.rfind(&window[*anchor_off..search_end])
                        else {
                            break;
                        };
                        let cand = rel;
                        if cand <= max_cand
                            && matches_masked(&window[cand..cand + pattern.len()], pattern)
                        {
                            let abs = chunk_start + cand as u64;
                            if abs < before_offset {
                                return Ok(Some(abs));
                            }
                        }
                        if rel == 0 {
                            break;
                        }
                        search_end = anchor_off + rel + anchor_bytes.len() - 1;
                    }
                } else {
                    for cand in (0..=max_cand).rev() {
                        if matches_masked(&window[cand..cand + pattern.len()], pattern) {
                            let abs = chunk_start + cand as u64;
                            if abs < before_offset {
                                return Ok(Some(abs));
                            }
                        }
                    }
                }
            }
        }

        on_progress(SearchProgress {
            scanned_bytes: end_pos - chunk_start,
            total_bytes: end_pos,
        });

        right_tail.clear();
        if overlap > 0 {
            let tail_len = window.len().min(overlap);
            right_tail.extend_from_slice(&window[..tail_len]);
        }
        chunk_end = chunk_start;
    }

    Ok(None)
}

fn collect_str_matches(
    haystack: &str,
    base_offset: u64,
    needle_lower: &[char],
    limits: HitLimits,
    next_start: &mut u64,
    out: &mut Vec<u64>,
) {
    if needle_lower.is_empty() {
        return;
    }
    for (byte_idx, _) in haystack.char_indices() {
        let tail = &haystack[byte_idx..];
        let mut matched = true;
        let mut t_chars = tail.chars();
        let mut n_idx = 0usize;
        while n_idx < needle_lower.len() {
            let Some(tc) = t_chars.next() else {
                matched = false;
                break;
            };
            for lc in tc.to_lowercase() {
                if n_idx >= needle_lower.len() || lc != needle_lower[n_idx] {
                    matched = false;
                    break;
                }
                n_idx += 1;
            }
            if !matched {
                break;
            }
        }
        if matched {
            let abs = base_offset + byte_idx as u64;
            if abs >= *next_start {
                out.push(abs);
                *next_start = abs + limits.spacing as u64;
                if out.len() >= limits.max_hits {
                    return;
                }
            }
        }
    }
}

fn encode_utf16_bytes(text: &str, endian: Endianness) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len() * 2);
    for unit in text.encode_utf16() {
        match endian {
            Endianness::Little => out.extend_from_slice(&unit.to_le_bytes()),
            Endianness::Big => out.extend_from_slice(&unit.to_be_bytes()),
        }
    }
    out
}

fn read_u16_at(bytes: &[u8], endian: Endianness) -> u16 {
    match endian {
        Endianness::Little => u16::from_le_bytes([bytes[0], bytes[1]]),
        Endianness::Big => u16::from_be_bytes([bytes[0], bytes[1]]),
    }
}

fn utf16_case_insensitive_matches(slice: &[u8], needle_lower: &[char], endian: Endianness) -> bool {
    if needle_lower.is_empty() {
        return false;
    }
    let units = slice
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| read_u16_at(c, endian));
    let mut decoded = char::decode_utf16(units);
    let mut n_idx = 0usize;
    while n_idx < needle_lower.len() {
        let Some(Ok(tc)) = decoded.next() else {
            return false;
        };
        for lc in tc.to_lowercase() {
            if n_idx >= needle_lower.len() || lc != needle_lower[n_idx] {
                return false;
            }
            n_idx += 1;
        }
    }
    decoded.next().is_none()
}

fn search_utf16_case_insensitive(
    source: &dyn ByteSource,
    needle: &str,
    endian: Endianness,
    start_offset: u64,
    limits: HitLimits,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(SearchProgress),
) -> Result<Vec<u64>, CoreError> {
    let needle_lower: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
    let needle_bytes_len = needle.encode_utf16().count() * 2;
    if needle_lower.is_empty() || needle_bytes_len == 0 {
        return Ok(Vec::new());
    }

    let total_len = source.len();
    let total_scan = total_len.saturating_sub(start_offset);
    if total_scan < needle_bytes_len as u64 {
        return Ok(Vec::new());
    }

    let overlap = needle_bytes_len.saturating_sub(1);
    let chunk_size = SEARCH_CHUNK_BYTES.max(needle_bytes_len * 2);
    let mut window = Vec::with_capacity(overlap + chunk_size);
    let mut read_buf = vec![0u8; chunk_size];
    let mut cursor = start_offset;
    let mut matches = Vec::new();
    let mut next_start = start_offset;

    while cursor < total_len {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }

        let to_read = (total_len - cursor).min(chunk_size as u64) as usize;
        let n = source.read_chunk(cursor, &mut read_buf[..to_read])?;
        if n == 0 {
            break;
        }

        let window_start_offset = cursor - window.len() as u64;
        window.extend_from_slice(&read_buf[..n]);

        if window.len() >= needle_bytes_len {
            let max_cand = window.len() - needle_bytes_len;
            let mut cand = next_start.saturating_sub(window_start_offset) as usize;
            while cand <= max_cand {
                if utf16_case_insensitive_matches(
                    &window[cand..cand + needle_bytes_len],
                    &needle_lower,
                    endian,
                ) {
                    let abs = window_start_offset + cand as u64;
                    matches.push(abs);
                    if matches.len() >= limits.max_hits {
                        return Ok(matches);
                    }
                    next_start = abs + limits.spacing as u64;
                    cand += limits.spacing;
                } else {
                    cand += 1;
                }
            }
        }

        cursor += n as u64;
        on_progress(SearchProgress {
            scanned_bytes: cursor - start_offset,
            total_bytes: total_scan,
        });

        if overlap == 0 {
            window.clear();
        } else if window.len() > overlap {
            let keep_from = window.len() - overlap;
            window.copy_within(keep_from.., 0);
            window.truncate(overlap);
        }
    }

    Ok(matches)
}

fn search_utf16_case_insensitive_prev(
    source: &dyn ByteSource,
    needle: &str,
    endian: Endianness,
    before_offset: u64,
    cancel: &AtomicBool,
    on_progress: &mut impl FnMut(SearchProgress),
) -> Result<Option<u64>, CoreError> {
    let needle_lower: Vec<char> = needle.chars().flat_map(char::to_lowercase).collect();
    let needle_bytes_len = needle.encode_utf16().count() * 2;
    if needle_lower.is_empty() || needle_bytes_len == 0 || before_offset == 0 {
        return Ok(None);
    }

    let total_len = source.len();
    let needle_u64 = needle_bytes_len as u64;
    if total_len < needle_u64 {
        return Ok(None);
    }

    let overlap = needle_bytes_len.saturating_sub(1);
    let chunk_size = SEARCH_CHUNK_BYTES.max(needle_bytes_len * 2);
    let end_pos = before_offset
        .saturating_add(needle_u64.saturating_sub(1))
        .min(total_len);
    let mut chunk_end = end_pos;
    let mut right_tail: Vec<u8> = Vec::with_capacity(overlap);
    let mut window: Vec<u8> = Vec::with_capacity(chunk_size + overlap);

    while chunk_end > 0 {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }

        let chunk_start = chunk_end.saturating_sub(chunk_size as u64);
        let to_read = (chunk_end - chunk_start) as usize;
        window.resize(to_read, 0);
        let n = source.read_chunk(chunk_start, &mut window[..to_read])?;
        if n == 0 {
            break;
        }
        window.truncate(n);
        window.extend_from_slice(&right_tail);

        if window.len() >= needle_bytes_len && chunk_start < before_offset {
            let max_by_window = window.len() - needle_bytes_len;
            let max_by_limit = before_offset.saturating_sub(chunk_start).saturating_sub(1);
            let max_cand = max_by_window.min(usize::try_from(max_by_limit).unwrap_or(usize::MAX));
            for cand in (0..=max_cand).rev() {
                if utf16_case_insensitive_matches(
                    &window[cand..cand + needle_bytes_len],
                    &needle_lower,
                    endian,
                ) {
                    let abs = chunk_start + cand as u64;
                    if abs < before_offset {
                        return Ok(Some(abs));
                    }
                }
            }
        }

        on_progress(SearchProgress {
            scanned_bytes: end_pos - chunk_start,
            total_bytes: end_pos,
        });

        right_tail.clear();
        if overlap > 0 {
            let tail_len = window.len().min(overlap);
            right_tail.extend_from_slice(&window[..tail_len]);
        }
        chunk_end = chunk_start;
    }

    Ok(None)
}

/// Character encoding of an extracted string run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum StringEncoding {
    Ascii,
    Utf16Le,
    Utf16Be,
}

impl StringEncoding {
    /// Short display badge for UI and CLI output.
    pub fn label(self) -> &'static str {
        match self {
            Self::Ascii => "ASCII",
            Self::Utf16Le => "UTF-16LE",
            Self::Utf16Be => "UTF-16BE",
        }
    }
}

/// Options controlling streaming printable string extraction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringExtractOptions {
    /// Minimum number of characters required to emit a string (clamped to >= 1).
    pub min_len: usize,
    /// Maximum number of extracted strings returned before truncating.
    pub max_results: usize,
    /// Maximum decoded characters retained per string (longer runs keep their full `byte_len`).
    pub max_string_chars: usize,
    /// Extract printable ASCII runs (`0x20..=0x7E`).
    pub ascii: bool,
    /// Extract printable UTF-16LE ASCII runs (`[0x20..=0x7E, 0x00]`).
    pub utf16_le: bool,
    /// Extract printable UTF-16BE ASCII runs (`[0x00, 0x20..=0x7E]`).
    pub utf16_be: bool,
}

impl Default for StringExtractOptions {
    fn default() -> Self {
        Self {
            min_len: 4,
            max_results: 20_000,
            max_string_chars: 256,
            ascii: true,
            utf16_le: true,
            utf16_be: false,
        }
    }
}

/// Single printable string discovered inside a [`ByteSource`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtractedString {
    /// Starting byte offset in the source.
    pub offset: u64,
    /// Total encoded byte length of the run.
    pub byte_len: usize,
    /// Detected encoding.
    pub encoding: StringEncoding,
    /// Decoded preview text (capped at `max_string_chars`).
    pub text: String,
}

struct StringExtractSink<'a> {
    min_len: usize,
    max_chars: usize,
    out: &'a mut Vec<ExtractedString>,
}

struct AsciiRunState {
    start: u64,
    char_count: usize,
    byte_len: usize,
    buf: String,
}

impl AsciiRunState {
    fn new() -> Self {
        Self {
            start: 0,
            char_count: 0,
            byte_len: 0,
            buf: String::new(),
        }
    }

    fn flush(&mut self, sink: &mut StringExtractSink<'_>) {
        if self.char_count >= sink.min_len {
            sink.out.push(ExtractedString {
                offset: self.start,
                byte_len: self.byte_len,
                encoding: StringEncoding::Ascii,
                text: std::mem::take(&mut self.buf),
            });
        } else {
            self.buf.clear();
        }
        self.char_count = 0;
        self.byte_len = 0;
    }

    fn push_byte(&mut self, offset: u64, b: u8, sink: &mut StringExtractSink<'_>) {
        if (0x20..=0x7E).contains(&b) {
            if self.char_count == 0 {
                self.start = offset;
            }
            if self.buf.len() < sink.max_chars {
                self.buf.push(b as char);
            }
            self.char_count += 1;
            self.byte_len += 1;
        } else if self.char_count > 0 {
            self.flush(sink);
        }
    }
}

struct Utf16LaneState {
    encoding: StringEncoding,
    endian: Endianness,
    pending: Option<(u64, u8)>,
    start: u64,
    char_count: usize,
    byte_len: usize,
    buf: String,
}

impl Utf16LaneState {
    fn new(encoding: StringEncoding, endian: Endianness) -> Self {
        Self {
            encoding,
            endian,
            pending: None,
            start: 0,
            char_count: 0,
            byte_len: 0,
            buf: String::new(),
        }
    }

    fn flush(&mut self, sink: &mut StringExtractSink<'_>) {
        if self.char_count >= sink.min_len {
            sink.out.push(ExtractedString {
                offset: self.start,
                byte_len: self.byte_len,
                encoding: self.encoding,
                text: std::mem::take(&mut self.buf),
            });
        } else {
            self.buf.clear();
        }
        self.char_count = 0;
        self.byte_len = 0;
    }

    fn push_pair(&mut self, pair_offset: u64, b0: u8, b1: u8, sink: &mut StringExtractSink<'_>) {
        let code = match self.endian {
            Endianness::Little => u16::from_le_bytes([b0, b1]),
            Endianness::Big => u16::from_be_bytes([b0, b1]),
        };
        if (0x0020..=0x007E).contains(&code) {
            if self.char_count == 0 {
                self.start = pair_offset;
            }
            if self.buf.len() < sink.max_chars {
                self.buf.push((code as u8) as char);
            }
            self.char_count += 1;
            self.byte_len += 2;
        } else if self.char_count > 0 {
            self.flush(sink);
        }
    }

    fn feed_chunk(
        &mut self,
        chunk_start: u64,
        slice: &[u8],
        skip_first_if_zero: bool,
        sink: &mut StringExtractSink<'_>,
    ) {
        let mut idx = if skip_first_if_zero && chunk_start == 0 {
            1
        } else {
            0
        };
        if idx >= slice.len() {
            return;
        }
        if let Some((prev_off, prev_b)) = self.pending.take() {
            self.push_pair(prev_off, prev_b, slice[idx], sink);
            idx += 1;
        }
        while idx + 1 < slice.len() {
            self.push_pair(chunk_start + idx as u64, slice[idx], slice[idx + 1], sink);
            idx += 2;
        }
        if idx < slice.len() {
            self.pending = Some((chunk_start + idx as u64, slice[idx]));
        }
    }
}

/// Streams `source` in 1 MiB chunks to extract printable ASCII and UTF-16LE/BE strings.
pub fn extract_strings(
    source: &dyn ByteSource,
    opts: StringExtractOptions,
    cancel: &AtomicBool,
    mut on_progress: impl FnMut(SearchProgress),
) -> Result<(Vec<ExtractedString>, bool), CoreError> {
    let total_len = source.len();
    if total_len == 0 || opts.max_results == 0 || (!opts.ascii && !opts.utf16_le && !opts.utf16_be)
    {
        return Ok((Vec::new(), false));
    }

    let mut out = Vec::new();
    let mut truncated = false;
    let mut sink = StringExtractSink {
        min_len: opts.min_len.max(1),
        max_chars: opts.max_string_chars.max(1),
        out: &mut out,
    };

    let mut ascii_state = AsciiRunState::new();
    let mut le_even = Utf16LaneState::new(StringEncoding::Utf16Le, Endianness::Little);
    let mut le_odd = Utf16LaneState::new(StringEncoding::Utf16Le, Endianness::Little);
    let mut be_even = Utf16LaneState::new(StringEncoding::Utf16Be, Endianness::Big);
    let mut be_odd = Utf16LaneState::new(StringEncoding::Utf16Be, Endianness::Big);

    let buf_len = (total_len.min(SEARCH_CHUNK_BYTES as u64) as usize).max(1);
    let mut buf = vec![0u8; buf_len];
    let mut cursor = 0u64;

    while cursor < total_len {
        if cancel.load(Ordering::Relaxed) {
            return Err(CoreError::Cancelled);
        }
        let to_read = (total_len - cursor).min(SEARCH_CHUNK_BYTES as u64) as usize;
        let n = source.read_chunk(cursor, &mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        let slice = &buf[..n];

        if opts.ascii {
            for (i, &b) in slice.iter().enumerate() {
                ascii_state.push_byte(cursor + i as u64, b, &mut sink);
            }
        }
        if opts.utf16_le {
            le_even.feed_chunk(cursor, slice, false, &mut sink);
            le_odd.feed_chunk(cursor, slice, true, &mut sink);
        }
        if opts.utf16_be {
            be_even.feed_chunk(cursor, slice, false, &mut sink);
            be_odd.feed_chunk(cursor, slice, true, &mut sink);
        }

        cursor += n as u64;
        on_progress(SearchProgress {
            scanned_bytes: cursor,
            total_bytes: total_len,
        });

        sink.out
            .sort_by(|a, b| a.offset.cmp(&b.offset).then(a.encoding.cmp(&b.encoding)));
        if sink.out.len() > opts.max_results {
            truncated = true;
            sink.out.truncate(opts.max_results);
        }

        if truncated && sink.out.len() >= opts.max_results {
            let cutoff = sink.out.last().map(|s| s.offset).unwrap_or(0);
            let mut active_min_start: Option<u64> = None;
            let mut consider = |active: bool, start: u64| {
                if active {
                    active_min_start = Some(active_min_start.map_or(start, |m| m.min(start)));
                }
            };
            if opts.ascii {
                consider(ascii_state.char_count > 0, ascii_state.start);
            }
            if opts.utf16_le {
                consider(le_even.char_count > 0, le_even.start);
                consider(le_odd.char_count > 0, le_odd.start);
            }
            if opts.utf16_be {
                consider(be_even.char_count > 0, be_even.start);
                consider(be_odd.char_count > 0, be_odd.start);
            }
            if active_min_start.is_none_or(|s| s > cutoff) && cursor > cutoff {
                break;
            }
        }
    }

    if opts.ascii {
        ascii_state.flush(&mut sink);
    }
    if opts.utf16_le {
        le_even.flush(&mut sink);
        le_odd.flush(&mut sink);
    }
    if opts.utf16_be {
        be_even.flush(&mut sink);
        be_odd.flush(&mut sink);
    }

    out.sort_by(|a, b| a.offset.cmp(&b.offset).then(a.encoding.cmp(&b.encoding)));
    if out.len() > opts.max_results {
        truncated = true;
        out.truncate(opts.max_results);
    }
    Ok((out, truncated))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::SliceSource;

    #[test]
    fn match_runs_join_adjacent_matches_and_skip_overlapping_ones() {
        let mut matches = MatchRuns::default();
        assert_eq!((matches.count(), matches.match_len()), (0, 0));
        assert!(!matches.push(SearchMatch { offset: 0, len: 0 }));

        for offset in [2, 4, 5, 6, 9, 3, 11] {
            assert!(matches.push(SearchMatch { offset, len: 2 }));
        }
        assert!(!matches.push(SearchMatch { offset: 20, len: 3 }));
        assert_eq!(matches.runs(), [2..8, 9..13]);
        assert_eq!((matches.count(), matches.byte_len()), (5, 10));
    }

    #[test]
    fn for_each_match_continues_after_each_batch() {
        let src = SliceSource::from(b"aaaaaaa-aaa-aa--aaaa".as_slice());
        let cancel = AtomicBool::new(false);
        let text = SearchQuery::Utf8 {
            text: "AA".to_owned(),
            case_sensitive: false,
        };
        let regex = SearchQuery::Regex {
            pattern: "aa".to_owned(),
            case_sensitive: true,
        };
        for query in [SearchQuery::Bytes(b"aa".to_vec()), text, regex] {
            let mut offsets = Vec::new();
            let mut scanned = Vec::new();
            for_each_match(
                &src,
                &query,
                &cancel,
                |progress| scanned.push(progress.scanned_bytes),
                |hit| {
                    offsets.push(hit.offset);
                    hit.len == 2
                },
            )
            .unwrap();
            assert_eq!(offsets, [0, 2, 4, 8, 12, 16, 18], "{query:?}");
            // After each batch, however few bytes it takes, and at the end.
            assert_eq!(scanned, [6, 18, 20], "{query:?}");

            // Stops in the second batch.
            let mut seen = 0;
            for_each_match(
                &src,
                &query,
                &cancel,
                |_| {},
                |_| {
                    seen += 1;
                    seen < 5
                },
            )
            .unwrap();
            assert_eq!(seen, 5);
        }
    }
}
