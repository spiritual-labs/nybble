use std::sync::atomic::{AtomicBool, Ordering};

use crate::error::CoreError;

/// Maximum number of NFA instructions permitted per compiled regex.
pub const MAX_REGEX_STATES: usize = 1024;
/// Maximum repetition bound `{m,n}` permitted per quantifier.
pub const MAX_REGEX_REPEAT: usize = 64;
/// Maximum byte length of a single regex match (also sets the streaming chunk overlap).
pub const MAX_REGEX_MATCH_BYTES: usize = 4096;
/// Maximum nesting depth of `(...)` groups, which bounds parser and compiler recursion.
pub const MAX_REGEX_NESTING: usize = 128;

/// 256-bit byte class predicate for `O(1)` ASCII/byte matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ByteClass([u64; 4]);

impl ByteClass {
    const fn empty() -> Self {
        Self([0; 4])
    }

    const fn all() -> Self {
        Self([u64::MAX; 4])
    }

    #[inline]
    fn insert(&mut self, b: u8) {
        self.0[(b >> 6) as usize] |= 1u64 << (b & 63);
    }

    fn insert_range(&mut self, start: u8, end: u8) {
        for b in start..=end {
            self.insert(b);
        }
    }

    fn insert_ascii_caseless(&mut self, b: u8) {
        self.insert(b);
        if b.is_ascii_alphabetic() {
            self.insert(b ^ 0x20);
        }
    }

    fn invert(&mut self) {
        for word in &mut self.0 {
            *word = !*word;
        }
    }

    fn union_with(&mut self, other: Self) {
        for (dst, src) in self.0.iter_mut().zip(other.0) {
            *dst |= src;
        }
    }

    #[inline]
    const fn contains(self, b: u8) -> bool {
        (self.0[(b >> 6) as usize] & (1u64 << (b & 63))) != 0
    }
}

#[derive(Debug, Clone)]
enum Ast {
    Literal(ByteClass),
    Concat(Vec<Ast>),
    Alt(Vec<Ast>),
    Repeat {
        inner: Box<Ast>,
        min: usize,
        max: Option<usize>,
        lazy: bool,
    },
}

struct Parser<'a> {
    src: &'a [u8],
    pos: usize,
    case_sensitive: bool,
    dot_matches_newline: bool,
    /// Number of currently open `(` groups.
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(pattern: &'a str, case_sensitive: bool) -> Self {
        Self {
            src: pattern.as_bytes(),
            pos: 0,
            case_sensitive,
            dot_matches_newline: false,
            depth: 0,
        }
    }

    fn peek(&self) -> Option<u8> {
        self.src.get(self.pos).copied()
    }

    fn next_byte(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_leading_flags(&mut self) -> Result<(), CoreError> {
        while self.src[self.pos..].starts_with(b"(?") {
            let rest = &self.src[self.pos + 2..];
            if rest.starts_with(b":") {
                break;
            }
            let Some(close_rel) = rest.iter().position(|&b| b == b')') else {
                break;
            };
            let flags = &rest[..close_rel];
            if flags.is_empty() || !flags.iter().all(|&b| b == b'i' || b == b's') {
                break;
            }
            for &f in flags {
                match f {
                    b'i' => self.case_sensitive = false,
                    b's' => self.dot_matches_newline = true,
                    _ => {}
                }
            }
            self.pos += 2 + close_rel + 1;
        }
        Ok(())
    }

    fn parse(&mut self) -> Result<Ast, CoreError> {
        check_group_nesting(self.src)?;
        self.parse_leading_flags()?;
        if self.pos >= self.src.len() {
            return Err(CoreError::InvalidRegexPattern(
                "regex pattern must not be empty".to_owned(),
            ));
        }
        let ast = self.parse_alt()?;
        if self.pos < self.src.len() {
            return Err(CoreError::InvalidRegexPattern(format!(
                "unexpected ')' at position {}",
                self.pos
            )));
        }
        Ok(ast)
    }

    fn parse_alt(&mut self) -> Result<Ast, CoreError> {
        let mut branches = vec![self.parse_concat()?];
        while self.peek() == Some(b'|') {
            self.pos += 1;
            branches.push(self.parse_concat()?);
        }
        for b in &branches {
            if matches!(b, Ast::Concat(items) if items.is_empty()) {
                return Err(CoreError::InvalidRegexPattern(
                    "empty alternation branch is not allowed".to_owned(),
                ));
            }
        }
        if branches.len() == 1 {
            Ok(branches.pop().expect("single branch"))
        } else {
            Ok(Ast::Alt(branches))
        }
    }

    fn parse_concat(&mut self) -> Result<Ast, CoreError> {
        let mut items = Vec::new();
        while let Some(b) = self.peek() {
            if b == b')' || b == b'|' {
                break;
            }
            items.push(self.parse_piece()?);
        }
        if items.len() == 1 {
            Ok(items.pop().expect("single item"))
        } else {
            Ok(Ast::Concat(items))
        }
    }

    fn parse_piece(&mut self) -> Result<Ast, CoreError> {
        let mut atom = self.parse_atom()?;
        if let Some(q) = self.peek()
            && matches!(q, b'*' | b'+' | b'?' | b'{')
        {
            let (min, max) = match q {
                b'*' => {
                    self.pos += 1;
                    (0, None)
                }
                b'+' => {
                    self.pos += 1;
                    (1, None)
                }
                b'?' => {
                    self.pos += 1;
                    (0, Some(1))
                }
                b'{' => self.parse_brace_quantifier()?,
                _ => unreachable!(),
            };
            let lazy = if self.peek() == Some(b'?') {
                self.pos += 1;
                true
            } else {
                false
            };
            if let Some(next) = self.peek()
                && matches!(next, b'*' | b'+' | b'?' | b'{')
            {
                return Err(CoreError::InvalidRegexPattern(format!(
                    "multiple quantifiers at position {}",
                    self.pos
                )));
            }
            atom = Ast::Repeat {
                inner: Box::new(atom),
                min,
                max,
                lazy,
            };
        }
        Ok(atom)
    }

    fn parse_brace_quantifier(&mut self) -> Result<(usize, Option<usize>), CoreError> {
        let start_pos = self.pos;
        self.pos += 1; // '{'
        let Some(min) = self.parse_uint() else {
            return Err(CoreError::InvalidRegexPattern(format!(
                "invalid '{{...}}' quantifier at position {start_pos}"
            )));
        };
        if min > MAX_REGEX_REPEAT {
            return Err(CoreError::InvalidRegexPattern(format!(
                "repetition count {min} exceeds limit {MAX_REGEX_REPEAT}"
            )));
        }
        match self.peek() {
            Some(b'}') => {
                self.pos += 1;
                Ok((min, Some(min)))
            }
            Some(b',') => {
                self.pos += 1;
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    Ok((min, None))
                } else {
                    let Some(max) = self.parse_uint() else {
                        return Err(CoreError::InvalidRegexPattern(format!(
                            "invalid '{{m,n}}' upper bound at position {}",
                            self.pos
                        )));
                    };
                    if max > MAX_REGEX_REPEAT {
                        return Err(CoreError::InvalidRegexPattern(format!(
                            "repetition bound {max} exceeds limit {MAX_REGEX_REPEAT}"
                        )));
                    }
                    if max < min {
                        return Err(CoreError::InvalidRegexPattern(format!(
                            "repetition range {{{min},{max}}} has max < min"
                        )));
                    }
                    if self.next_byte() != Some(b'}') {
                        return Err(CoreError::InvalidRegexPattern(format!(
                            "unclosed '{{...}}' quantifier starting at position {start_pos}"
                        )));
                    }
                    Ok((min, Some(max)))
                }
            }
            _ => Err(CoreError::InvalidRegexPattern(format!(
                "unclosed '{{...}}' quantifier starting at position {start_pos}"
            ))),
        }
    }

    fn parse_uint(&mut self) -> Option<usize> {
        let start = self.pos;
        let mut val: usize = 0;
        while let Some(b) = self.peek() {
            if !b.is_ascii_digit() {
                break;
            }
            val = val.saturating_mul(10).saturating_add((b - b'0') as usize);
            self.pos += 1;
        }
        if self.pos == start { None } else { Some(val) }
    }

    fn parse_atom(&mut self) -> Result<Ast, CoreError> {
        let Some(b) = self.peek() else {
            return Err(CoreError::InvalidRegexPattern(
                "unexpected end of pattern".to_owned(),
            ));
        };
        match b {
            b'*' | b'+' | b'?' | b'{' => Err(CoreError::InvalidRegexPattern(format!(
                "nothing to repeat before '{}' at position {}",
                b as char, self.pos
            ))),
            b'^' | b'$' => Err(CoreError::InvalidRegexPattern(format!(
                "anchors ('^'/'$') are not supported in streaming byte search at position {}",
                self.pos
            ))),
            b'(' => {
                let open_pos = self.pos;
                if self.depth >= MAX_REGEX_NESTING {
                    return Err(nesting_error(open_pos));
                }
                self.pos += 1;
                if self.src[self.pos..].starts_with(b"?:") {
                    self.pos += 2;
                } else if self.peek() == Some(b'?') {
                    return Err(CoreError::InvalidRegexPattern(format!(
                        "unsupported group modifier '(?...' at position {open_pos}"
                    )));
                }
                if self.peek() == Some(b')') {
                    return Err(CoreError::InvalidRegexPattern(format!(
                        "empty group '()' at position {open_pos}"
                    )));
                }
                self.depth += 1;
                let inner = self.parse_alt();
                self.depth -= 1;
                let inner = inner?;
                if self.next_byte() != Some(b')') {
                    return Err(CoreError::InvalidRegexPattern(format!(
                        "unclosed '(' starting at position {open_pos}"
                    )));
                }
                Ok(inner)
            }
            b'[' => self.parse_char_class(),
            b'.' => {
                self.pos += 1;
                let mut cls = ByteClass::all();
                if !self.dot_matches_newline {
                    cls.0[0] &= !(1u64 << b'\n');
                }
                Ok(Ast::Literal(cls))
            }
            b'\\' => Ok(Ast::Literal(self.parse_escape(false)?)),
            raw => {
                if raw < 0x80 {
                    self.pos += 1;
                    let mut cls = ByteClass::empty();
                    if self.case_sensitive {
                        cls.insert(raw);
                    } else {
                        cls.insert_ascii_caseless(raw);
                    }
                    Ok(Ast::Literal(cls))
                } else {
                    let tail = std::str::from_utf8(&self.src[self.pos..]).map_err(|_| {
                        CoreError::InvalidRegexPattern(format!(
                            "non-ASCII byte 0x{raw:02X} in pattern; use \\x{raw:02X} escape"
                        ))
                    })?;
                    let ch = tail.chars().next().expect("non-empty UTF-8 slice");
                    let utf8_len = ch.len_utf8();
                    self.pos += utf8_len;
                    let items: Vec<Ast> = ch
                        .to_string()
                        .into_bytes()
                        .into_iter()
                        .map(|b| {
                            let mut cls = ByteClass::empty();
                            cls.insert(b);
                            Ast::Literal(cls)
                        })
                        .collect();
                    if items.len() == 1 {
                        Ok(items.into_iter().next().expect("single byte"))
                    } else {
                        Ok(Ast::Concat(items))
                    }
                }
            }
        }
    }

    fn parse_char_class(&mut self) -> Result<Ast, CoreError> {
        let open_pos = self.pos;
        self.pos += 1; // '['
        let negated = if self.peek() == Some(b'^') {
            self.pos += 1;
            true
        } else {
            false
        };

        let mut cls = ByteClass::empty();
        let mut prev_single: Option<(u8, bool)> = None;
        let mut first = true;

        loop {
            let Some(b) = self.peek() else {
                return Err(CoreError::InvalidRegexPattern(format!(
                    "unclosed '[' starting at position {open_pos}"
                )));
            };
            if b == b']' && !first {
                self.pos += 1;
                break;
            }
            first = false;

            if b == b'-'
                && let Some((lo, lo_foldable)) = prev_single
                && self.src.get(self.pos + 1).copied() != Some(b']')
            {
                self.pos += 1; // '-'
                let (hi, hi_foldable) = self.parse_class_single_byte()?;
                if hi < lo {
                    return Err(CoreError::InvalidRegexPattern(format!(
                        "character class range out of order at position {}",
                        self.pos
                    )));
                }
                if !self.case_sensitive && (lo_foldable || hi_foldable) {
                    for ch in lo..=hi {
                        cls.insert_ascii_caseless(ch);
                    }
                } else {
                    cls.insert_range(lo, hi);
                }
                prev_single = None;
                continue;
            }

            if b == b'\\' {
                let is_hex = matches!(self.src.get(self.pos + 1).copied(), Some(b'x' | b'X'));
                let esc = self.parse_escape(true)?;
                cls.union_with(esc);
                // Explicit \xHH escapes stay exact even under (?i), matching \xHH outside [...].
                prev_single = single_byte_of_class(esc).map(|v| (v, !is_hex));
            } else if b < 0x80 {
                self.pos += 1;
                if self.case_sensitive {
                    cls.insert(b);
                } else {
                    cls.insert_ascii_caseless(b);
                }
                prev_single = Some((b, true));
            } else {
                return Err(CoreError::InvalidRegexPattern(format!(
                    "non-ASCII byte 0x{b:02X} inside `[...]` at position {}; use \\x{b:02X}",
                    self.pos
                )));
            }
        }

        if negated {
            cls.invert();
        }
        Ok(Ast::Literal(cls))
    }

    fn parse_class_single_byte(&mut self) -> Result<(u8, bool), CoreError> {
        let Some(b) = self.peek() else {
            return Err(CoreError::InvalidRegexPattern(
                "unexpected end inside character class range".to_owned(),
            ));
        };
        if b == b'\\' {
            let is_hex = matches!(self.src.get(self.pos + 1).copied(), Some(b'x' | b'X'));
            let esc = self.parse_escape(true)?;
            let byte = single_byte_of_class(esc).ok_or_else(|| {
                CoreError::InvalidRegexPattern(
                    "shorthand class cannot be a character range endpoint".to_owned(),
                )
            })?;
            Ok((byte, !is_hex))
        } else if b < 0x80 {
            self.pos += 1;
            Ok((b, true))
        } else {
            Err(CoreError::InvalidRegexPattern(format!(
                "non-ASCII byte 0x{b:02X} inside `[...]` at position {}; use \\x{b:02X}",
                self.pos
            )))
        }
    }

    fn parse_escape(&mut self, in_class: bool) -> Result<ByteClass, CoreError> {
        self.pos += 1; // '\'
        let Some(ch) = self.next_byte() else {
            return Err(CoreError::InvalidRegexPattern(
                "trailing '\\' at end of pattern".to_owned(),
            ));
        };
        let mut cls = ByteClass::empty();
        match ch {
            b'x' | b'X' => {
                let h1 = self.next_byte();
                let h2 = self.next_byte();
                let (Some(a), Some(b)) = (h1, h2) else {
                    return Err(CoreError::InvalidRegexPattern(
                        "incomplete \\xHH hex byte escape".to_owned(),
                    ));
                };
                if !a.is_ascii_hexdigit() || !b.is_ascii_hexdigit() {
                    return Err(CoreError::InvalidRegexPattern(format!(
                        "invalid \\x{}{} hex byte escape",
                        a as char, b as char
                    )));
                }
                let hex = [a, b];
                let s = std::str::from_utf8(&hex).expect("verified ASCII hex digits");
                let val = u8::from_str_radix(s, 16).expect("verified ASCII hex digits");
                cls.insert(val);
            }
            b'n' => cls.insert(b'\n'),
            b'r' => cls.insert(b'\r'),
            b't' => cls.insert(b'\t'),
            b'0' => cls.insert(0),
            b'd' => cls.insert_range(b'0', b'9'),
            b'D' => {
                cls.insert_range(b'0', b'9');
                cls.invert();
            }
            b'w' => {
                cls.insert_range(b'0', b'9');
                cls.insert_range(b'A', b'Z');
                cls.insert_range(b'a', b'z');
                cls.insert(b'_');
            }
            b'W' => {
                cls.insert_range(b'0', b'9');
                cls.insert_range(b'A', b'Z');
                cls.insert_range(b'a', b'z');
                cls.insert(b'_');
                cls.invert();
            }
            b's' => {
                for b in [b' ', b'\t', b'\n', b'\r', 0x0B, 0x0C] {
                    cls.insert(b);
                }
            }
            b'S' => {
                for b in [b' ', b'\t', b'\n', b'\r', 0x0B, 0x0C] {
                    cls.insert(b);
                }
                cls.invert();
            }
            b'b' | b'B' | b'A' | b'Z' | b'z' | b'1'..=b'9' => {
                return Err(CoreError::InvalidRegexPattern(format!(
                    "unsupported escape '\\{}'",
                    ch as char
                )));
            }
            other => {
                let _ = in_class;
                cls.insert(other);
            }
        }
        Ok(cls)
    }
}

fn nesting_error(pos: usize) -> CoreError {
    CoreError::InvalidRegexPattern(format!(
        "group nesting exceeds {MAX_REGEX_NESTING} levels at position {pos}"
    ))
}

/// Rejects patterns nested deeper than [`MAX_REGEX_NESTING`] with a linear, non-recursive
/// scan, so hostile input fails before reaching the recursive-descent parser (whose own
/// depth counter remains the authoritative bound). Escaped bytes and `[...]` bodies are
/// skipped exactly as the parser tokenizes them.
fn check_group_nesting(src: &[u8]) -> Result<(), CoreError> {
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < src.len() {
        match src[i] {
            b'\\' => i += 1,
            b'[' => {
                i += 1;
                if src.get(i) == Some(&b'^') {
                    i += 1;
                }
                let mut first = true;
                while i < src.len() {
                    match src[i] {
                        b']' if !first => break,
                        b'\\' => i += 1,
                        _ => {}
                    }
                    first = false;
                    i += 1;
                }
            }
            b'(' => {
                depth += 1;
                if depth > MAX_REGEX_NESTING {
                    return Err(nesting_error(i));
                }
            }
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        i += 1;
    }
    Ok(())
}

fn single_byte_of_class(cls: ByteClass) -> Option<u8> {
    let total_ones: u32 = cls.0.iter().map(|w| w.count_ones()).sum();
    if total_ones != 1 {
        return None;
    }
    for (word_idx, &word) in cls.0.iter().enumerate() {
        if word != 0 {
            return Some((word_idx * 64 + word.trailing_zeros() as usize) as u8);
        }
    }
    None
}

#[derive(Debug, Clone)]
enum Insn {
    Byte { cls: ByteClass, next: usize },
    Split(usize, usize),
    Match,
}

#[derive(Debug, Clone)]
struct Fragment {
    start: usize,
    outs: Vec<PatchSlot>,
}

#[derive(Debug, Clone, Copy)]
enum PatchSlot {
    ByteNext(usize),
    SplitLeft(usize),
    SplitRight(usize),
}

struct Compiler {
    insns: Vec<Insn>,
}

impl Compiler {
    fn new() -> Self {
        Self { insns: Vec::new() }
    }

    fn emit(&mut self, insn: Insn) -> Result<usize, CoreError> {
        if self.insns.len() >= MAX_REGEX_STATES {
            return Err(CoreError::InvalidRegexPattern(format!(
                "compiled regex exceeds {MAX_REGEX_STATES} NFA states"
            )));
        }
        let id = self.insns.len();
        self.insns.push(insn);
        Ok(id)
    }

    fn patch(&mut self, outs: &[PatchSlot], target: usize) {
        for &slot in outs {
            match slot {
                PatchSlot::ByteNext(idx) => {
                    if let Insn::Byte { next, .. } = &mut self.insns[idx] {
                        *next = target;
                    }
                }
                PatchSlot::SplitLeft(idx) => {
                    if let Insn::Split(left, _) = &mut self.insns[idx] {
                        *left = target;
                    }
                }
                PatchSlot::SplitRight(idx) => {
                    if let Insn::Split(_, right) = &mut self.insns[idx] {
                        *right = target;
                    }
                }
            }
        }
    }

    fn compile_ast(&mut self, ast: &Ast) -> Result<Fragment, CoreError> {
        match ast {
            Ast::Literal(cls) => {
                let idx = self.emit(Insn::Byte {
                    cls: *cls,
                    next: usize::MAX,
                })?;
                Ok(Fragment {
                    start: idx,
                    outs: vec![PatchSlot::ByteNext(idx)],
                })
            }
            Ast::Concat(items) => {
                let mut iter = items.iter();
                let Some(first) = iter.next() else {
                    return Err(CoreError::InvalidRegexPattern(
                        "empty concatenation".to_owned(),
                    ));
                };
                let mut acc = self.compile_ast(first)?;
                for item in iter {
                    let next_frag = self.compile_ast(item)?;
                    self.patch(&acc.outs, next_frag.start);
                    acc.outs = next_frag.outs;
                }
                Ok(acc)
            }
            Ast::Alt(branches) => {
                let compiled: Vec<Fragment> = branches
                    .iter()
                    .map(|b| self.compile_ast(b))
                    .collect::<Result<_, _>>()?;
                let mut iter = compiled.into_iter().rev();
                let mut acc = iter.next().expect("non-empty alt branches");
                for left in iter {
                    let split = self.emit(Insn::Split(left.start, acc.start))?;
                    let mut outs = left.outs;
                    outs.extend(acc.outs);
                    acc = Fragment { start: split, outs };
                }
                Ok(acc)
            }
            Ast::Repeat {
                inner,
                min,
                max,
                lazy,
            } => {
                let mut frags = Vec::new();
                for _ in 0..*min {
                    frags.push(self.compile_ast(inner)?);
                }

                match max {
                    None => {
                        let tail = self.compile_ast(inner)?;
                        let split = if *lazy {
                            self.emit(Insn::Split(usize::MAX, tail.start))?
                        } else {
                            self.emit(Insn::Split(tail.start, usize::MAX))?
                        };
                        self.patch(&tail.outs, split);
                        let exit_slot = if *lazy {
                            PatchSlot::SplitLeft(split)
                        } else {
                            PatchSlot::SplitRight(split)
                        };
                        frags.push(Fragment {
                            start: split,
                            outs: vec![exit_slot],
                        });
                    }
                    Some(hi) => {
                        for _ in *min..*hi {
                            let opt = self.compile_ast(inner)?;
                            let split = if *lazy {
                                self.emit(Insn::Split(usize::MAX, opt.start))?
                            } else {
                                self.emit(Insn::Split(opt.start, usize::MAX))?
                            };
                            let mut outs = opt.outs;
                            outs.push(if *lazy {
                                PatchSlot::SplitLeft(split)
                            } else {
                                PatchSlot::SplitRight(split)
                            });
                            frags.push(Fragment { start: split, outs });
                        }
                    }
                }

                if frags.is_empty() {
                    return Err(CoreError::InvalidRegexPattern(
                        "quantifier must have non-zero capacity".to_owned(),
                    ));
                }
                let mut iter = frags.into_iter();
                let mut acc = iter.next().expect("at least one fragment");
                for f in iter {
                    self.patch(&acc.outs, f.start);
                    acc.outs = f.outs;
                }
                Ok(acc)
            }
        }
    }
}

/// Compiled linear-time Thompson-NFA regular expression over raw bytes / ASCII text.
///
/// Guaranteed `O(N * M)` worst-case runtime per scan (zero catastrophic backtracking),
/// supporting `\xHH` raw byte escapes, character classes, alternation, grouping,
/// greedy/lazy quantifiers, and ASCII case-insensitive flags.
#[derive(Debug, Clone)]
pub struct CompiledRegex {
    insns: Vec<Insn>,
    start: usize,
}

#[derive(Debug, Clone, Copy)]
struct Thread {
    pc: usize,
    start: usize,
}

struct NfaScratch {
    visited_gen: Vec<u32>,
    gen_id: u32,
    /// Reusable epsilon-closure stack, so following splits never allocates per step.
    stack: Vec<usize>,
}

/// Outcome of [`CompiledRegex::pike_scan`].
enum PikeScan {
    Found(usize, usize),
    NotFound,
    /// A thread reached [`MAX_REGEX_MATCH_BYTES`] before any match was found.
    AgedOut,
}

#[cfg(test)]
thread_local! {
    static NFA_STEPS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// Counts one thread stepped over one input byte (test builds only).
#[inline(always)]
fn count_nfa_step() {
    #[cfg(test)]
    NFA_STEPS.with(|steps| steps.set(steps.get() + 1));
}

impl NfaScratch {
    fn new(num_states: usize) -> Self {
        Self {
            visited_gen: vec![0; num_states],
            gen_id: 0,
            stack: Vec::with_capacity(16),
        }
    }

    fn next_gen(&mut self) -> u32 {
        self.gen_id = self.gen_id.wrapping_add(1);
        if self.gen_id == 0 {
            self.visited_gen.fill(0);
            self.gen_id = 1;
        }
        self.gen_id
    }
}

impl CompiledRegex {
    /// Compiles `pattern` into a linear-time Thompson NFA.
    pub fn compile(pattern: &str, case_sensitive: bool) -> Result<Self, CoreError> {
        let mut parser = Parser::new(pattern, case_sensitive);
        let ast = parser.parse()?;
        let mut compiler = Compiler::new();
        let frag = compiler.compile_ast(&ast)?;
        let match_id = compiler.emit(Insn::Match)?;
        compiler.patch(&frag.outs, match_id);
        Ok(Self {
            insns: compiler.insns,
            start: frag.start,
        })
    }

    /// Finds the leftmost non-empty match `(start, len)` in `hay`, if any.
    pub fn find_in_slice(&self, hay: &[u8]) -> Option<(usize, usize)> {
        self.find_in_slice_from(hay, 0)
    }

    /// Collects up to `limit` non-overlapping leftmost matches `(start, len)` in `hay`.
    pub fn find_all_in_slice(&self, hay: &[u8], limit: usize) -> Vec<(usize, usize)> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while out.len() < limit && pos < hay.len() {
            let Some((start, len)) = self.find_in_slice_from(hay, pos) else {
                break;
            };
            out.push((start, len));
            pos = start.saturating_add(len.max(1));
        }
        out
    }

    /// Finds the latest non-empty match `(start, len)` with `start < max_start`.
    pub fn find_last_in_slice(&self, hay: &[u8], max_start: usize) -> Option<(usize, usize)> {
        let cancel = AtomicBool::new(false);
        self.find_last_in_slice_cancel(hay, max_start, &cancel)
            .ok()
            .flatten()
    }

    /// Single-pass `O(N * M)` rightmost-start match search with cancellation support.
    pub(crate) fn find_last_in_slice_cancel(
        &self,
        hay: &[u8],
        max_start: usize,
        cancel: &AtomicBool,
    ) -> Result<Option<(usize, usize)>, CoreError> {
        let bound = max_start.min(hay.len());
        if bound == 0 {
            return Ok(None);
        }

        let mut scratch = NfaScratch::new(self.insns.len());
        let mut curr_start: Vec<Option<usize>> = vec![None; self.insns.len()];
        let mut next_start: Vec<Option<usize>> = vec![None; self.insns.len()];
        let mut curr_pcs: Vec<usize> = Vec::with_capacity(64);
        let mut next_pcs: Vec<usize> = Vec::with_capacity(64);
        let mut best_start: Option<usize> = None;

        for pos in 0..=hay.len() {
            if pos & 4095 == 0 && cancel.load(Ordering::Relaxed) {
                return Err(CoreError::Cancelled);
            }
            if pos < bound {
                let gen_id = scratch.next_gen();
                let mut stack = vec![self.start];
                while let Some(cur_pc) = stack.pop() {
                    if cur_pc >= self.insns.len() || scratch.visited_gen[cur_pc] == gen_id {
                        continue;
                    }
                    scratch.visited_gen[cur_pc] = gen_id;
                    match self.insns[cur_pc] {
                        Insn::Match => {}
                        Insn::Split(left, right) => {
                            stack.push(right);
                            stack.push(left);
                        }
                        Insn::Byte { .. } => {
                            if curr_start[cur_pc].is_none() {
                                curr_pcs.push(cur_pc);
                            }
                            curr_start[cur_pc] = Some(pos);
                        }
                    }
                }
            }

            if pos == hay.len() {
                break;
            }
            if curr_pcs.is_empty() {
                continue;
            }

            // Descending start order + single per-step visited_gen preserves exact largest start in O(M).
            curr_pcs.sort_unstable_by(|&a, &b| curr_start[b].cmp(&curr_start[a]));
            let byte = hay[pos];
            let gen_id = scratch.next_gen();

            for &pc in &curr_pcs {
                let Some(st) = curr_start[pc].take() else {
                    continue;
                };
                if pos - st >= MAX_REGEX_MATCH_BYTES {
                    continue;
                }
                if let Insn::Byte { cls, next: dst } = self.insns[pc]
                    && cls.contains(byte)
                {
                    let mut stack = vec![dst];
                    while let Some(cur_pc) = stack.pop() {
                        if cur_pc >= self.insns.len() || scratch.visited_gen[cur_pc] == gen_id {
                            continue;
                        }
                        scratch.visited_gen[cur_pc] = gen_id;
                        match self.insns[cur_pc] {
                            Insn::Match => {
                                best_start = Some(best_start.map_or(st, |b| b.max(st)));
                            }
                            Insn::Split(left, right) => {
                                stack.push(right);
                                stack.push(left);
                            }
                            Insn::Byte { .. } => {
                                if next_start[cur_pc].is_none() {
                                    next_pcs.push(cur_pc);
                                }
                                next_start[cur_pc] = Some(st);
                            }
                        }
                    }
                }
            }
            curr_pcs.clear();
            std::mem::swap(&mut curr_pcs, &mut next_pcs);
            std::mem::swap(&mut curr_start, &mut next_start);
        }

        Ok(best_start.and_then(|st| {
            let slice_end = hay.len().min(st.saturating_add(MAX_REGEX_MATCH_BYTES));
            self.find_in_slice_from_raw(&hay[..slice_end], st)
                .map(|(s, e)| (s, e - s))
        }))
    }

    /// PikeVM linear-time simulation starting scan at `scan_from`, bounding match length
    /// to [`MAX_REGEX_MATCH_BYTES`] without orphaning dominated shorter/younger matches.
    ///
    /// Threads die once they have consumed [`MAX_REGEX_MATCH_BYTES`] bytes, so each call
    /// steps at most that many bytes past the start of the match it returns. Two threads that
    /// reach the same state merge into the older (higher-priority) one; if that thread then
    /// dies of age before any match is found, the younger starts it absorbed could still match
    /// within their own budget. In that case the earliest end of any bounded match is located
    /// first (merging into the youngest start instead), and the leftmost-first scan is rerun
    /// from the earliest start that can reach it, where no thread can age out before that end.
    pub(crate) fn find_in_slice_from(
        &self,
        hay: &[u8],
        scan_from: usize,
    ) -> Option<(usize, usize)> {
        let mut scratch = NfaScratch::new(self.insns.len());
        let (start, end) = match self.pike_scan(hay, scan_from, true, &mut scratch) {
            PikeScan::Found(start, end) => (start, end),
            PikeScan::NotFound => return None,
            PikeScan::AgedOut => {
                let first_end = self.earliest_bounded_match_end(hay, scan_from, &mut scratch)?;
                let rescan_from = scan_from.max(first_end.saturating_sub(MAX_REGEX_MATCH_BYTES));
                match self.pike_scan(hay, rescan_from, false, &mut scratch) {
                    PikeScan::Found(start, end) => (start, end),
                    PikeScan::NotFound | PikeScan::AgedOut => return None,
                }
            }
        };
        Some((start, end - start))
    }

    fn find_in_slice_from_raw(&self, hay: &[u8], scan_from: usize) -> Option<(usize, usize)> {
        let mut scratch = NfaScratch::new(self.insns.len());
        match self.pike_scan(hay, scan_from, false, &mut scratch) {
            PikeScan::Found(start, end) => Some((start, end)),
            PikeScan::NotFound | PikeScan::AgedOut => None,
        }
    }

    /// Leftmost-first PikeVM from `scan_from` that drops any thread which has already
    /// consumed [`MAX_REGEX_MATCH_BYTES`] bytes (exactly as `find_last_in_slice_cancel` does).
    /// With `abort_on_unmatched_age`, returns [`PikeScan::AgedOut`] as soon as a thread is
    /// dropped that way before any match has been recorded.
    fn pike_scan(
        &self,
        hay: &[u8],
        scan_from: usize,
        abort_on_unmatched_age: bool,
        scratch: &mut NfaScratch,
    ) -> PikeScan {
        if scan_from >= hay.len() {
            return PikeScan::NotFound;
        }
        let mut curr: Vec<Thread> = Vec::with_capacity(64);
        let mut next: Vec<Thread> = Vec::with_capacity(64);
        let mut best: Option<(usize, usize)> = None;

        for pos in scan_from..=hay.len() {
            if best.is_none() && pos < hay.len() {
                let gen_id = scratch.next_gen();
                for t in &curr {
                    scratch.visited_gen[t.pc] = gen_id;
                }
                let _ =
                    self.add_thread(&mut curr, self.start, pos, pos, gen_id, scratch, &mut best);
            }

            if pos == hay.len() || curr.is_empty() {
                if best.is_some() || pos == hay.len() {
                    break;
                }
                continue;
            }

            let byte = hay[pos];
            next.clear();
            let gen_id = scratch.next_gen();

            for &t in &curr {
                count_nfa_step();
                if pos - t.start >= MAX_REGEX_MATCH_BYTES {
                    if abort_on_unmatched_age && best.is_none() {
                        return PikeScan::AgedOut;
                    }
                    continue;
                }
                if let Insn::Byte { cls, next: dst } = self.insns[t.pc]
                    && cls.contains(byte)
                    && self.add_thread(&mut next, dst, t.start, pos + 1, gen_id, scratch, &mut best)
                {
                    break;
                }
            }

            std::mem::swap(&mut curr, &mut next);
            if curr.is_empty() && best.is_some() {
                break;
            }
        }

        best.map_or(PikeScan::NotFound, |(start, end)| {
            PikeScan::Found(start, end)
        })
    }

    /// Returns the smallest end offset of any non-empty match of at most
    /// [`MAX_REGEX_MATCH_BYTES`] bytes that starts at or after `scan_from`.
    ///
    /// Threads are kept youngest-first, so threads meeting in one state merge into the
    /// youngest start, which has the most length budget left; aging can then never hide a
    /// reachable match.
    fn earliest_bounded_match_end(
        &self,
        hay: &[u8],
        scan_from: usize,
        scratch: &mut NfaScratch,
    ) -> Option<usize> {
        let mut curr: Vec<Thread> = Vec::with_capacity(64);
        let mut next: Vec<Thread> = Vec::with_capacity(64);
        let mut ignored = None;

        for (pos, &byte) in hay.iter().enumerate().skip(scan_from) {
            // A thread starting here is the youngest, so it claims its states first.
            next.clear();
            let gen_id = scratch.next_gen();
            let _ = self.add_thread(
                &mut next,
                self.start,
                pos,
                pos,
                gen_id,
                scratch,
                &mut ignored,
            );
            for &t in &curr {
                if scratch.visited_gen[t.pc] != gen_id {
                    scratch.visited_gen[t.pc] = gen_id;
                    next.push(t);
                }
            }
            std::mem::swap(&mut curr, &mut next);

            next.clear();
            let gen_id = scratch.next_gen();
            for &t in &curr {
                count_nfa_step();
                if pos - t.start >= MAX_REGEX_MATCH_BYTES {
                    continue;
                }
                if let Insn::Byte { cls, next: dst } = self.insns[t.pc]
                    && cls.contains(byte)
                    && self.add_thread(
                        &mut next,
                        dst,
                        t.start,
                        pos + 1,
                        gen_id,
                        scratch,
                        &mut ignored,
                    )
                {
                    return Some(pos + 1);
                }
            }
            std::mem::swap(&mut curr, &mut next);
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    fn add_thread(
        &self,
        list: &mut Vec<Thread>,
        pc: usize,
        start: usize,
        pos: usize,
        gen_id: u32,
        scratch: &mut NfaScratch,
        best: &mut Option<(usize, usize)>,
    ) -> bool {
        if pc >= self.insns.len() {
            return false;
        }
        // Explicit stack avoids recursion depth issues on nested splits.
        let stack = &mut scratch.stack;
        stack.clear();
        stack.push(pc);
        while let Some(cur_pc) = stack.pop() {
            if scratch.visited_gen[cur_pc] == gen_id {
                continue;
            }
            scratch.visited_gen[cur_pc] = gen_id;
            match self.insns[cur_pc] {
                Insn::Match => {
                    if pos > start {
                        *best = Some((start, pos));
                        return true;
                    }
                }
                Insn::Split(left, right) => {
                    stack.push(right);
                    stack.push(left);
                }
                Insn::Byte { .. } => {
                    list.push(Thread { pc: cur_pc, start });
                }
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{SearchQuery, SliceSource, search_all_matches};

    /// Runs `f` and returns its result with the number of NFA thread steps it took.
    fn count_steps<T>(f: impl FnOnce() -> T) -> (T, u64) {
        NFA_STEPS.with(|steps| steps.set(0));
        let out = f();
        (out, NFA_STEPS.with(|steps| steps.get()))
    }

    #[test]
    fn greedy_loop_over_long_run_takes_linear_steps() {
        let re = CompiledRegex::compile(r"\x00+", true).unwrap();
        let mut steps_by_len = Vec::new();
        for len in [256 * 1024, 512 * 1024] {
            let hay = vec![0u8; len];
            let (hits, steps) = count_steps(|| re.find_all_in_slice(&hay, usize::MAX));
            assert_eq!(hits.len(), len / MAX_REGEX_MATCH_BYTES);
            assert!(
                hits.iter()
                    .enumerate()
                    .all(|(i, &m)| m == (i * MAX_REGEX_MATCH_BYTES, MAX_REGEX_MATCH_BYTES))
            );
            assert!(steps <= 2 * len as u64, "{steps} NFA steps for {len} bytes");
            steps_by_len.push(steps);
        }
        // Doubling the input must roughly double the work, not quadruple it.
        assert!(steps_by_len[1] <= 2 * steps_by_len[0] + 64);
    }

    #[test]
    fn streaming_regex_search_over_padding_takes_linear_steps() {
        // Crosses the 1 MiB search window so the streaming lookahead path is exercised.
        let len = 1024 * 1024 + 8 * 1024;
        let src = SliceSource::from(vec![0u8; len]);
        let query = SearchQuery::Regex {
            pattern: r"\x00+".to_owned(),
            case_sensitive: true,
        };
        let cancel = AtomicBool::new(false);
        let (hits, steps) =
            count_steps(|| search_all_matches(&src, &query, 0, usize::MAX, &cancel, |_| {}));
        let hits = hits.unwrap();
        assert_eq!(hits.len(), len / MAX_REGEX_MATCH_BYTES);
        assert!(hits.iter().all(|m| m.len == MAX_REGEX_MATCH_BYTES));
        assert!(steps <= 2 * len as u64, "{steps} NFA steps for {len} bytes");
    }
}
