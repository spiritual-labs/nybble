//! Checks on text taken from files and schemas before it is shown or written into generated
//! output.

/// Whether `c` must not reach a terminal, a generated source comment or a CSV cell as it is, in
/// text taken from a file, a schema or a `.ksy` spec.
///
/// These are the control characters (C0, DEL and C1), which can send terminal escape sequences or
/// break a line, and the characters that can make text read differently from what it contains:
/// the Arabic letter mark (U+061C), the zero-width space, non-joiner and joiner and the
/// left-to-right and right-to-left marks (U+200B-U+200F), the line and paragraph separators and
/// the bidirectional embeddings and overrides (U+2028-U+202E), the word joiner and the invisible
/// operators (U+2060-U+2064), the bidirectional isolates (U+2066-U+2069) and the zero-width
/// no-break space, also used as a byte order mark (U+FEFF). Bidirectional formatting can make
/// source code read differently from how it compiles (Trojan Source, CVE-2021-42574).
///
/// Each output that checks for them keeps its own way of showing them, such as a `\u{..}` or a
/// `\uXXXX` escape. All of them are in the Basic Multilingual Plane, so each fits in one `\uXXXX`
/// escape.
pub fn is_unsafe_text_char(c: char) -> bool {
    c.is_control()
        || matches!(
            c,
            '\u{061C}'
                | '\u{200B}'..='\u{200F}'
                | '\u{2028}'..='\u{202E}'
                | '\u{2060}'..='\u{2064}'
                | '\u{2066}'..='\u{2069}'
                | '\u{FEFF}'
        )
}

#[cfg(test)]
mod tests {
    use super::is_unsafe_text_char;

    #[test]
    fn unsafe_text_chars_are_controls_and_invisible_or_bidi_formatting() {
        let expected: Vec<char> = ('\0'..='\u{1F}')
            .chain('\u{7F}'..='\u{9F}')
            .chain(['\u{061C}'])
            .chain('\u{200B}'..='\u{200F}')
            .chain('\u{2028}'..='\u{202E}')
            .chain('\u{2060}'..='\u{2064}')
            .chain('\u{2066}'..='\u{2069}')
            .chain(['\u{FEFF}'])
            .collect();
        let flagged: Vec<char> = ('\0'..=char::MAX)
            .filter(|&c| is_unsafe_text_char(c))
            .collect();
        assert_eq!(flagged, expected);
        assert!(flagged.iter().all(|&c| u32::from(c) <= 0xFFFF));
    }
}
