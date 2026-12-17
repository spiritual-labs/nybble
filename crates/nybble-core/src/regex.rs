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
                        // The optional copies nest, `x{0,2}` = `(?:x(?:x)?)?`: skipping one copy
                        // skips all later ones, so a further repetition is only tried after an
                        // earlier one, as in backtracking engines. (Chaining independent `x?`
                        // copies matches the same strings but prefers differently when lazy.)
                        let mut optional: Option<Fragment> = None;
                        let mut body_outs = Vec::new();
                        for _ in *min..*hi {
                            let opt = self.compile_ast(inner)?;
                            let split = if *lazy {
                                self.emit(Insn::Split(usize::MAX, opt.start))?
                            } else {
                                self.emit(Insn::Split(opt.start, usize::MAX))?
                            };
                            let skip = if *lazy {
                                PatchSlot::SplitLeft(split)
                            } else {
                                PatchSlot::SplitRight(split)
                            };
                            match optional.as_mut() {
                                None => {
                                    optional = Some(Fragment {
                                        start: split,
                                        outs: vec![skip],
                                    });
                                }
                                Some(frag) => {
                                    self.patch(&body_outs, split);
                                    frag.outs.push(skip);
                                }
                            }
                            body_outs = opt.outs;
                        }
                        if let Some(mut frag) = optional {
                            frag.outs.extend(body_outs);
                            frags.push(frag);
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
    /// The NFA's edges reversed, for finding where a match starts once its end is known.
    rev: ReverseNfa,
    /// Longest match returned: [`MAX_REGEX_MATCH_BYTES`], or a small bound in tests.
    max_match: usize,
}

#[derive(Debug, Clone, Copy)]
struct Thread {
    pc: usize,
    start: usize,
}

/// A thread of the backward scan: its state and the end of the match it would complete.
#[derive(Debug, Clone, Copy)]
struct RevThread {
    pc: usize,
    end: usize,
}

/// The compiled NFA's edges, reversed.
#[derive(Debug, Clone)]
struct ReverseNfa {
    /// For each state, the `Split` states with an edge to it.
    split_preds: Vec<Vec<usize>>,
    /// For each state, the `Byte` states whose `next` is that state.
    byte_preds: Vec<Vec<usize>>,
    /// The states that reach `Match` without consuming a byte.
    match_closure: Vec<usize>,
}

impl ReverseNfa {
    fn new(insns: &[Insn]) -> Self {
        let mut split_preds = vec![Vec::new(); insns.len()];
        let mut byte_preds = vec![Vec::new(); insns.len()];
        for (pc, insn) in insns.iter().enumerate() {
            match *insn {
                Insn::Split(left, right) => {
                    for to in [left, right] {
                        if let Some(preds) = split_preds.get_mut(to) {
                            preds.push(pc);
                        }
                    }
                }
                Insn::Byte { next, .. } => {
                    if let Some(preds) = byte_preds.get_mut(next) {
                        preds.push(pc);
                    }
                }
                Insn::Match => {}
            }
        }
        let mut seen = vec![false; insns.len()];
        let mut stack: Vec<usize> = insns
            .iter()
            .enumerate()
            .filter_map(|(pc, insn)| matches!(insn, Insn::Match).then_some(pc))
            .collect();
        let mut match_closure = Vec::new();
        while let Some(pc) = stack.pop() {
            if std::mem::replace(&mut seen[pc], true) {
                continue;
            }
            match_closure.push(pc);
            stack.extend_from_slice(&split_preds[pc]);
        }
        Self {
            split_preds,
            byte_preds,
            match_closure,
        }
    }
}

struct NfaScratch {
    visited_gen: Vec<u32>,
    /// Start of the thread that visited each state in the current generation.
    visited_start: Vec<usize>,
    gen_id: u32,
    /// Reusable epsilon-closure stack, so following splits never allocates per step.
    stack: Vec<usize>,
    /// Youngest start that [`CompiledRegex::add_thread`] merged into an older thread.
    youngest_absorbed: Option<usize>,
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
            visited_start: vec![0; num_states],
            gen_id: 0,
            stack: Vec::with_capacity(16),
            youngest_absorbed: None,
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
        Self::compile_bounded(pattern, case_sensitive, MAX_REGEX_MATCH_BYTES)
    }

    /// Compiles `pattern` with `max_match` in place of [`MAX_REGEX_MATCH_BYTES`], so tests can
    /// reach the bound with short inputs.
    fn compile_bounded(
        pattern: &str,
        case_sensitive: bool,
        max_match: usize,
    ) -> Result<Self, CoreError> {
        let mut parser = Parser::new(pattern, case_sensitive);
        let ast = parser.parse()?;
        let mut compiler = Compiler::new();
        let frag = compiler.compile_ast(&ast)?;
        let match_id = compiler.emit(Insn::Match)?;
        compiler.patch(&frag.outs, match_id);
        let rev = ReverseNfa::new(&compiler.insns);
        Ok(Self {
            insns: compiler.insns,
            start: frag.start,
            rev,
            max_match: max_match.max(1),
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
                if pos - st >= self.max_match {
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

        // `best_start` is exact: threads merge into the youngest start, which has the most
        // length budget left. Among its bounded matches, the anchored scan picks the preferred one.
        Ok(
            best_start.and_then(|st| match self.pike_scan(hay, st, true, &mut scratch) {
                PikeScan::Found(start, end) => Some((start, end - start)),
                PikeScan::NotFound | PikeScan::AgedOut => None,
            }),
        )
    }

    /// Finds the leftmost non-empty match of at most [`MAX_REGEX_MATCH_BYTES`] bytes that starts
    /// at or after `scan_from`, as `(start, len)`. Among the bounded matches at that start, the
    /// one the pattern prefers wins, as with a backtracking engine (leftmost-first).
    ///
    /// A leftmost-first PikeVM finds it directly unless a thread dies of age: threads reaching
    /// the same state merge into the older one, so a thread that ages out may have absorbed
    /// younger starts that still had a bounded match. The scan reports that case, and the match
    /// is then found exactly in three bounded passes: the earliest end of any bounded match
    /// (merging into the youngest start, so aging hides nothing), the leftmost start of a
    /// bounded match (running the NFA backwards from just past that end), and an anchored scan
    /// from that start alone, where every thread shares one start and merging loses nothing.
    ///
    /// Each call steps at most a few times [`MAX_REGEX_MATCH_BYTES`] bytes beyond the end of
    /// the match it returns, so repeated calls stay linear in the input.
    pub(crate) fn find_in_slice_from(
        &self,
        hay: &[u8],
        scan_from: usize,
    ) -> Option<(usize, usize)> {
        let mut scratch = NfaScratch::new(self.insns.len());
        let (start, end) = match self.pike_scan(hay, scan_from, false, &mut scratch) {
            PikeScan::Found(start, end) => (start, end),
            PikeScan::NotFound => return None,
            PikeScan::AgedOut => {
                let first_end = self.earliest_bounded_match_end(hay, scan_from, &mut scratch)?;
                let lowest_start = scan_from.max(first_end.saturating_sub(self.max_match));
                let start =
                    self.leftmost_bounded_match_start(hay, lowest_start, first_end, &mut scratch)?;
                match self.pike_scan(hay, start, true, &mut scratch) {
                    PikeScan::Found(start, end) => (start, end),
                    PikeScan::NotFound | PikeScan::AgedOut => return None,
                }
            }
        };
        Some((start, end - start))
    }

    /// Leftmost-first PikeVM from `scan_from` that drops any thread which has already consumed
    /// `max_match` bytes (exactly as `find_last_in_slice_cancel` does).
    ///
    /// With `anchored`, only matches starting at `scan_from` are considered. Every thread then
    /// has the same start and ages with the others, so merging loses nothing and the result is
    /// exact. Otherwise, returns [`PikeScan::AgedOut`] as soon as a thread dies of age while it
    /// is older than every match found so far and a younger start has been merged into an older
    /// thread: that start could still have matched within its own budget.
    fn pike_scan(
        &self,
        hay: &[u8],
        scan_from: usize,
        anchored: bool,
        scratch: &mut NfaScratch,
    ) -> PikeScan {
        if scan_from >= hay.len() {
            return PikeScan::NotFound;
        }
        let mut curr: Vec<Thread> = Vec::with_capacity(64);
        let mut next: Vec<Thread> = Vec::with_capacity(64);
        let mut best: Option<(usize, usize)> = None;
        scratch.youngest_absorbed = None;

        for pos in scan_from..=hay.len() {
            if best.is_none() && pos < hay.len() && (!anchored || pos == scan_from) {
                let gen_id = scratch.next_gen();
                for t in &curr {
                    scratch.visited_gen[t.pc] = gen_id;
                    scratch.visited_start[t.pc] = t.start;
                }
                let _ =
                    self.add_thread(&mut curr, self.start, pos, pos, gen_id, scratch, &mut best);
            }

            if pos == hay.len() || curr.is_empty() {
                if best.is_some() || anchored || pos == hay.len() {
                    break;
                }
                continue;
            }

            let byte = hay[pos];
            next.clear();
            let gen_id = scratch.next_gen();

            for &t in &curr {
                count_nfa_step();
                if pos - t.start >= self.max_match {
                    // Only a thread older than the match found so far can have absorbed starts
                    // further left, and only if some younger start was merged into an older
                    // thread at all.
                    if !anchored
                        && best.is_none_or(|(match_start, _)| t.start < match_start)
                        && scratch.youngest_absorbed.is_some_and(|s| s > t.start)
                    {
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

    /// Returns the smallest end offset of any non-empty match of at most `max_match` bytes
    /// that starts at or after `scan_from`.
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
                    scratch.visited_start[t.pc] = t.start;
                    next.push(t);
                }
            }
            std::mem::swap(&mut curr, &mut next);

            next.clear();
            let gen_id = scratch.next_gen();
            for &t in &curr {
                count_nfa_step();
                if pos - t.start >= self.max_match {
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

    /// Returns the smallest start at or after `lowest_start` of a non-empty match of at most
    /// `max_match` bytes, given that no such match ends before `first_end`.
    ///
    /// A match starting before `first_end` ends before `first_end + max_match`, so the NFA is
    /// run backwards from there down to `lowest_start`, with a thread entering at every end
    /// from `first_end` on. Threads meeting in one state merge into the one with the nearest
    /// end, which has the most length budget left, so aging can never hide a start that has a
    /// bounded match, and the smallest start reached is exact.
    fn leftmost_bounded_match_start(
        &self,
        hay: &[u8],
        lowest_start: usize,
        first_end: usize,
        scratch: &mut NfaScratch,
    ) -> Option<usize> {
        let mut curr: Vec<RevThread> = Vec::with_capacity(64);
        let mut next: Vec<RevThread> = Vec::with_capacity(64);
        let mut found = None;
        let mut pos = hay.len().min(first_end.saturating_add(self.max_match - 1));

        while pos > lowest_start && (pos >= first_end || !curr.is_empty()) {
            // Step every thread back over `hay[pos - 1]`. A thread whose match ends here is the
            // youngest, so it claims its states first, and `next` stays ordered by end.
            let byte = hay[pos - 1];
            next.clear();
            let gen_id = scratch.next_gen();
            if pos >= first_end {
                for &pc in &self.rev.match_closure {
                    if self.step_back(pc, pos, byte, gen_id, scratch, &mut next) {
                        found = Some(pos - 1);
                    }
                }
            }
            for &t in &curr {
                count_nfa_step();
                if t.end - pos < self.max_match
                    && self.step_back(t.pc, t.end, byte, gen_id, scratch, &mut next)
                {
                    found = Some(pos - 1);
                }
            }
            std::mem::swap(&mut curr, &mut next);
            pos -= 1;
        }
        found
    }

    /// Adds to `next`, for a match ending at `end`, every state from which consuming `byte`
    /// (after following any splits) leads to `pc`. Returns whether the start state is one.
    fn step_back(
        &self,
        pc: usize,
        end: usize,
        byte: u8,
        gen_id: u32,
        scratch: &mut NfaScratch,
        next: &mut Vec<RevThread>,
    ) -> bool {
        let mut reached_start = false;
        for &byte_pc in &self.rev.byte_preds[pc] {
            let Insn::Byte { cls, .. } = self.insns[byte_pc] else {
                continue;
            };
            if !cls.contains(byte) {
                continue;
            }
            let stack = &mut scratch.stack;
            stack.clear();
            stack.push(byte_pc);
            while let Some(cur) = stack.pop() {
                if scratch.visited_gen[cur] == gen_id {
                    continue;
                }
                scratch.visited_gen[cur] = gen_id;
                reached_start |= cur == self.start;
                next.push(RevThread { pc: cur, end });
                stack.extend_from_slice(&self.rev.split_preds[cur]);
            }
        }
        reached_start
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
                // Another thread got here first; if it is older, this start merges into it.
                if scratch.visited_start[cur_pc] < start {
                    scratch.youngest_absorbed = scratch.youngest_absorbed.max(Some(start));
                }
                continue;
            }
            scratch.visited_gen[cur_pc] = gen_id;
            scratch.visited_start[cur_pc] = start;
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

    #[test]
    fn leftmost_bounded_match_survives_threads_that_age_out() {
        // BEGIN at 0, 3000 and 5000, ERROR at 7000, END at 8000. Only the BEGIN at 5000 is within
        // 4096 bytes of END; the younger BEGINs merge into the oldest thread, which ages out.
        let re = CompiledRegex::compile("(?s)BEGIN.*END|ERROR", true).unwrap();
        let mut log = vec![b'.'; 9000];
        for at in [0, 3000, 5000] {
            log[at..at + 5].copy_from_slice(b"BEGIN");
        }
        log[7000..7005].copy_from_slice(b"ERROR");
        log[8000..8003].copy_from_slice(b"END");
        assert_eq!(re.find_in_slice(&log), Some((5000, 3003)));
        assert_eq!(re.find_all_in_slice(&log, 8), vec![(5000, 3003)]);
        assert_eq!(re.find_last_in_slice(&log, log.len()), Some((7000, 5)));

        // The same, but ERROR matches before the oldest thread ages out: the BEGIN at 3000 still
        // has END within 4096 bytes, so it is the leftmost bounded match.
        let mut log = vec![b'.'; 6100];
        for at in [0, 3000] {
            log[at..at + 5].copy_from_slice(b"BEGIN");
        }
        log[3500..3505].copy_from_slice(b"ERROR");
        log[6000..6003].copy_from_slice(b"END");
        assert_eq!(re.find_in_slice(&log), Some((3000, 3003)));
        assert_eq!(re.find_all_in_slice(&log, 8), vec![(3000, 3003)]);

        // 'a' x 5000, 'z', 'a' x 999, 'y', 'a' x 100: `.{2,}y` matches from 1905 within 4096 bytes.
        let re = CompiledRegex::compile(".{2,}y|z", true).unwrap();
        let mut hay = vec![b'a'; 6101];
        hay[5000] = b'z';
        hay[6000] = b'y';
        assert_eq!(re.find_in_slice(&hay), Some((1905, 4096)));
        assert_eq!(re.find_all_in_slice(&hay, 8), vec![(1905, 4096)]);
    }

    #[test]
    fn counted_repetition_tries_further_copies_after_earlier_ones() {
        // `x{0,2}?` is `(?:x(?:x)??)??`: after a first copy, stopping is tried before a second
        // copy, and both before the first copy's next alternative, as in backtracking engines.
        let re = CompiledRegex::compile("(?:ab?){0,2}?b", true).unwrap();
        assert_eq!(re.find_in_slice(b"abab"), Some((0, 4)));
        let re = CompiledRegex::compile("(?:ab?){0,2}b", true).unwrap();
        assert_eq!(re.find_in_slice(b"abab"), Some((0, 4)));
        let re = CompiledRegex::compile("(?:ab?){1,3}?b", true).unwrap();
        assert_eq!(re.find_in_slice(b"ababab"), Some((0, 6)));
        // Matched text is unchanged for patterns where only one copy can apply.
        let re = CompiledRegex::compile("a{2,4}?", true).unwrap();
        assert_eq!(re.find_in_slice(b"aaaaa"), Some((0, 2)));
        let re = CompiledRegex::compile("a{2,4}", true).unwrap();
        assert_eq!(re.find_in_slice(b"aaaaa"), Some((0, 4)));
    }

    /// A small pattern syntax tree with a backtracking matcher, as an independent oracle.
    enum Re {
        /// The bytes matched, and how the pattern writes them.
        Set(&'static [u8], &'static str),
        Cat(Vec<Re>),
        Alt(Vec<Re>),
        Rep {
            inner: Box<Re>,
            min: usize,
            max: Option<usize>,
            lazy: bool,
        },
    }

    /// Oracle state: the haystack, cut at the match-length bound, and a step budget.
    struct Oracle<'a> {
        hay: &'a [u8],
        steps: u64,
    }

    const ORACLE_STEPS: u64 = 200_000;

    impl Re {
        fn nullable(&self) -> bool {
            match self {
                Re::Set(..) => false,
                Re::Cat(items) => items.iter().all(Re::nullable),
                Re::Alt(items) => items.iter().any(Re::nullable),
                Re::Rep { inner, min, .. } => *min == 0 || inner.nullable(),
            }
        }

        fn render(&self, out: &mut String) {
            match self {
                Re::Set(_, text) => out.push_str(text),
                Re::Cat(items) => {
                    for item in items {
                        if matches!(item, Re::Alt(_)) {
                            out.push_str("(?:");
                            item.render(out);
                            out.push(')');
                        } else {
                            item.render(out);
                        }
                    }
                }
                Re::Alt(items) => {
                    for (i, item) in items.iter().enumerate() {
                        if i > 0 {
                            out.push('|');
                        }
                        item.render(out);
                    }
                }
                Re::Rep {
                    inner,
                    min,
                    max,
                    lazy,
                } => {
                    if matches!(**inner, Re::Set(..)) {
                        inner.render(out);
                    } else {
                        out.push_str("(?:");
                        inner.render(out);
                        out.push(')');
                    }
                    match (min, max) {
                        (0, None) => out.push('*'),
                        (1, None) => out.push('+'),
                        (0, Some(1)) => out.push('?'),
                        (m, None) => out.push_str(&format!("{{{m},}}")),
                        (m, Some(x)) if m == x => out.push_str(&format!("{{{m}}}")),
                        (m, Some(x)) => out.push_str(&format!("{{{m},{x}}}")),
                    }
                    if *lazy {
                        out.push('?');
                    }
                }
            }
        }

        /// Calls `k` with the end of each way `self` matches at `pos`, in the order a
        /// backtracking engine tries them, until `k` returns true.
        fn walk(
            &self,
            o: &mut Oracle,
            pos: usize,
            k: &mut dyn FnMut(&mut Oracle, usize) -> bool,
        ) -> bool {
            o.steps += 1;
            if o.steps > ORACLE_STEPS {
                return false;
            }
            match self {
                Re::Set(bytes, _) => {
                    pos < o.hay.len() && bytes.contains(&o.hay[pos]) && k(o, pos + 1)
                }
                Re::Cat(items) => Re::walk_cat(items, o, pos, k),
                Re::Alt(items) => items.iter().any(|item| item.walk(o, pos, k)),
                Re::Rep {
                    inner,
                    min,
                    max,
                    lazy,
                } => Re::walk_rep(inner, (*min, *max, *lazy), 0, o, pos, k),
            }
        }

        fn walk_cat(
            items: &[Re],
            o: &mut Oracle,
            pos: usize,
            k: &mut dyn FnMut(&mut Oracle, usize) -> bool,
        ) -> bool {
            match items.split_first() {
                None => k(o, pos),
                Some((first, rest)) => first.walk(o, pos, &mut |o, p| Re::walk_cat(rest, o, p, k)),
            }
        }

        fn walk_rep(
            inner: &Re,
            spec: (usize, Option<usize>, bool),
            count: usize,
            o: &mut Oracle,
            pos: usize,
            k: &mut dyn FnMut(&mut Oracle, usize) -> bool,
        ) -> bool {
            let (min, max, lazy) = spec;
            let again = |o: &mut Oracle, k: &mut dyn FnMut(&mut Oracle, usize) -> bool| {
                inner.walk(o, pos, &mut |o, p| {
                    Re::walk_rep(inner, spec, count + 1, o, p, k)
                })
            };
            if count < min {
                return again(o, k);
            }
            if max == Some(count) {
                return k(o, pos);
            }
            // A lazy repetition tries stopping first, a greedy one tries another round first.
            if lazy && k(o, pos) {
                return true;
            }
            again(o, k) || (!lazy && k(o, pos))
        }

        /// The preferred non-empty match at `start` of at most `bound` bytes, as its end, or
        /// `Err(())` when the step budget ran out.
        fn match_at(&self, hay: &[u8], start: usize, bound: usize) -> Result<Option<usize>, ()> {
            let mut o = Oracle {
                hay: &hay[..hay.len().min(start + bound)],
                steps: 0,
            };
            let mut end = None;
            self.walk(&mut o, start, &mut |_, e| {
                end = (e > start).then_some(e);
                end.is_some()
            });
            if o.steps > ORACLE_STEPS {
                Err(())
            } else {
                Ok(end)
            }
        }
    }

    struct Rng(u64);

    impl Rng {
        fn below(&mut self, n: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 % n as u64) as usize
        }
    }

    const SETS: [(&[u8], &str); 9] = [
        (b"a", "a"),
        (b"b", "b"),
        (b"c", "c"),
        (b"x", "x"),
        (b"y", "y"),
        (b"z", "z"),
        (b"ab", "[ab]"),
        (b"abcxy", "[^z]"),
        (b"abcxyz", "."),
    ];

    fn random_re(rng: &mut Rng, depth: usize) -> Re {
        let set = |rng: &mut Rng| {
            let (bytes, text) = SETS[rng.below(SETS.len())];
            Re::Set(bytes, text)
        };
        if depth == 0 || rng.below(10) < 3 {
            return set(rng);
        }
        match rng.below(10) {
            0..=3 => Re::Cat(
                (0..2 + rng.below(3))
                    .map(|_| random_re(rng, depth - 1))
                    .collect(),
            ),
            4 | 5 => Re::Alt(
                (0..2 + rng.below(2))
                    .map(|_| random_re(rng, depth - 1))
                    .collect(),
            ),
            _ => {
                let mut inner = random_re(rng, depth - 1);
                if inner.nullable() {
                    inner = set(rng);
                }
                let (min, max) = match rng.below(6) {
                    0 | 1 => (0, None),
                    2 => (1, None),
                    3 => (0, Some(1)),
                    4 => (rng.below(3), None),
                    _ => {
                        let min = rng.below(3);
                        (min, Some((min + rng.below(3)).max(1)))
                    }
                };
                Re::Rep {
                    inner: Box::new(inner),
                    min,
                    max,
                    lazy: rng.below(3) == 0,
                }
            }
        }
    }

    fn random_hay(rng: &mut Rng, max_len: usize) -> Vec<u8> {
        let style = rng.below(4);
        (0..1 + rng.below(max_len))
            .map(|_| {
                let any = b"abcxyz"[rng.below(6)];
                match style {
                    0 => any,
                    1 if rng.below(8) == 0 => any,
                    1 => b'c',
                    2 if rng.below(6) == 0 => any,
                    2 => b'a',
                    _ if rng.below(16) == 0 => b'b',
                    _ if rng.below(3) == 0 => b'x',
                    _ => b'a',
                }
            })
            .collect()
    }

    #[test]
    fn bounded_search_agrees_with_a_backtracking_oracle() {
        // With a 16-byte bound, short inputs reach the bound often: threads age out, merge and
        // compete in every way the search has to get right.
        const BOUND: usize = 16;
        let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
        let mut compared = 0;
        'cases: for _ in 0..20_000 {
            let re = random_re(&mut rng, 3);
            let mut pattern = String::new();
            re.render(&mut pattern);
            let hay = random_hay(&mut rng, 64);
            let compiled = CompiledRegex::compile_bounded(&pattern, true, BOUND).unwrap();
            let mut starts = Vec::with_capacity(hay.len());
            for start in 0..hay.len() {
                match re.match_at(&hay, start, BOUND) {
                    Ok(end) => starts.push(end.map(|end| (start, end - start))),
                    Err(()) => continue 'cases,
                }
            }
            compared += 1;
            let shown = String::from_utf8_lossy(&hay);

            let mut expected = Vec::new();
            let mut from = 0;
            while let Some(&(start, len)) = starts[from.min(hay.len())..].iter().flatten().next() {
                expected.push((start, len));
                from = start + len;
            }
            assert_eq!(
                compiled.find_all_in_slice(&hay, usize::MAX),
                expected,
                "find all {pattern:?} in {shown:?}"
            );

            for max_start in [hay.len(), hay.len() / 2] {
                let expected = starts[..max_start].iter().rev().flatten().next().copied();
                assert_eq!(
                    compiled.find_last_in_slice(&hay, max_start),
                    expected,
                    "find last {pattern:?} before {max_start} in {shown:?}"
                );
            }
        }
        assert!(
            compared > 3500,
            "only {compared} cases stayed within the oracle's budget"
        );
    }
}
