//! Limits on a schema's own strings (`name`, `id`, magic `hex` and `extensions`), how the `.ksy`
//! importer keeps the schemas it writes within them, and how much of a schema its errors quote.

use nybble_formats::{SchemaSpec, import_ksy_to_toml};

/// Loads a schema with the top-level keys `top` and one field.
fn schema(top: &str) -> Result<SchemaSpec, String> {
    SchemaSpec::from_toml(&format!("{top}\n[[fields]]\nname = \"A\"\nkind = \"u8\"\n"))
        .map_err(|err| err.to_string())
}

#[track_caller]
fn accepted(top: &str) -> SchemaSpec {
    schema(top).unwrap_or_else(|err| panic!("rejected: {err}"))
}

#[track_caller]
fn rejected(top: &str, expected: &str) {
    let err = schema(top).unwrap_err();
    assert_eq!(err, format!("invalid schema: {expected}"));
}

#[test]
fn schema_names_ids_magics_and_extensions_are_bounded() {
    let n = |len: usize| "n".repeat(len);
    let n32 = n(32);

    // Names may be up to 1 KiB once trimmed, ids up to 256 bytes.
    let spec = accepted(&format!(
        "name = \"  {}  \"\nid = \" {} \"",
        n(1024),
        n(256)
    ));
    assert_eq!((spec.name.len(), spec.id.len()), (1024, 256));
    accepted(&format!("name = \"{}\"\nid = \"x\"", "\u{e9}".repeat(512)));
    rejected(
        &format!("name = \"{}\"\nid = \"x\"", n(1025)),
        &format!("schema `name` '{n32}...' is longer than 1024 bytes"),
    );
    rejected(
        &format!("name = \"{}\"\nid = \"x\"", "\u{e9}".repeat(513)),
        &format!(
            "schema `name` '{}...' is longer than 1024 bytes",
            "\u{e9}".repeat(32)
        ),
    );
    rejected(
        &format!("name = \"x\"\nid = \"{}\"", n(257)),
        &format!("schema `id` '{n32}...' is longer than 256 bytes"),
    );

    // A magic's `hex` may be up to 2 KiB, room for a 256-byte pattern written as `0xFF, ` each.
    let pattern = vec!["0xFF"; 256].join(", ");
    let spec = accepted(&format!(
        "name = \"x\"\nid = \"x\"\nmagic = {{ hex = \"{pattern}\" }}"
    ));
    assert_eq!(spec.magic.unwrap().hex, pattern);
    let padded = |len: usize| format!("00{}", " ".repeat(len - 2));
    for (open, close) in [
        ("magic = { hex = \"", "\" }"),
        ("[[magics]]\nhex = \"", "\""),
    ] {
        accepted(&format!(
            "name = \"x\"\nid = \"x\"\n{open}{}{close}",
            padded(2048)
        ));
        rejected(
            &format!("name = \"x\"\nid = \"x\"\n{open}{}{close}", padded(2049)),
            &format!(
                "magic `hex` '00{}...' is longer than 2048 bytes",
                " ".repeat(30)
            ),
        );
    }

    // Up to 32 extensions of up to 255 bytes each, not counting a leading dot.
    let extensions = |count: usize, len: usize| {
        let list: Vec<String> = (0..count).map(|i| format!("\".{i:0>len$}\"")).collect();
        format!(
            "name = \"x\"\nid = \"x\"\nextensions = [{}]",
            list.join(", ")
        )
    };
    let spec = accepted(&extensions(32, 255));
    assert_eq!(spec.extensions.len(), 32);
    assert!(spec.extensions.iter().all(|ext| ext.len() == 255));
    rejected(
        &extensions(33, 3),
        "schema declares 33 extensions (at most 32)",
    );
    rejected(
        &extensions(1, 256),
        &format!(
            "schema extension '{}...' is longer than 255 bytes",
            "0".repeat(32)
        ),
    );
}

/// A `.ksy` spec with the `meta` entries `meta` and one field.
fn ksy(meta: &str) -> String {
    format!("meta:\n{meta}\n  endian: le\n  license: MIT\nseq:\n  - id: a\n    type: u1\n")
}

#[test]
fn imported_schemas_shorten_or_drop_strings_over_the_limits() {
    // A long title is cut at a character boundary and a long id at 256 bytes, without the
    // underscore the cut leaves at its end.
    let title = format!("Title! {}", "\u{e9}".repeat(600));
    let id = "abc_".repeat(80);
    let report = import_ksy_to_toml(&ksy(&format!("  id: {id}\n  title: {title}"))).unwrap();
    assert_eq!(report.name, format!("Title! {}", "\u{e9}".repeat(508)));
    assert_eq!(report.id, id[..256].trim_end_matches('_'));
    assert!(report.id.len() == 255 && report.id.ends_with("abc"));
    for warning in [
        "shortened `meta.id` to the schema limit of 256 bytes",
        "shortened `meta.title` to the schema limit of 1024 bytes",
    ] {
        assert!(report.warnings.iter().any(|w| w == warning), "{warning}");
    }
    let spec = SchemaSpec::from_toml(&report.toml).unwrap();
    assert_eq!((spec.name, spec.id), (report.name, report.id));

    // Without a title, the name is made from the shortened id.
    let report = import_ksy_to_toml(&ksy(&format!("  id: {}", "x".repeat(300)))).unwrap();
    assert_eq!(report.id, "x".repeat(256));
    assert_eq!(report.name, format!("X{}", "x".repeat(255)));

    // Titles and ids at the limits are kept as they are, without warnings about them.
    let title = "\u{e9}".repeat(512);
    let report = import_ksy_to_toml(&ksy(&format!(
        "  id: {}\n  title: {title}",
        "y".repeat(256)
    )))
    .unwrap();
    assert_eq!(
        (report.name.as_str(), report.id.len()),
        (title.as_str(), 256)
    );
    assert!(!report.warnings.iter().any(|w| w.contains("shortened")));

    // Extensions over 255 bytes, and those past the 32nd, are dropped with a warning.
    let mut list = vec![format!("  - {}", "z".repeat(256))];
    list.extend((0..40).map(|i| format!("  - e{i}")));
    let report = import_ksy_to_toml(&ksy(&format!(
        "  id: many\n  file-extension:\n{}",
        list.join("\n")
    )))
    .unwrap();
    let spec = SchemaSpec::from_toml(&report.toml).unwrap();
    let kept: Vec<String> = (0..32).map(|i| format!("e{i}")).collect();
    assert_eq!(spec.extensions, kept);
    assert!(report.warnings.iter().any(|w| w
        == "dropped 9 `meta.file-extension` value(s): a schema may declare at most 32 \
            extensions of at most 255 bytes each"));
    let report = import_ksy_to_toml(&ksy("  id: few\n  file-extension:\n  - a\n  - b")).unwrap();
    let spec = SchemaSpec::from_toml(&report.toml).unwrap();
    assert_eq!(spec.extensions, ["a", "b"]);
    assert!(!report.warnings.iter().any(|w| w.contains("file-extension")));
}

/// The error `SchemaSpec::from_toml` reports for `src`.
fn from_toml_error(src: &str) -> String {
    SchemaSpec::from_toml(src).unwrap_err().to_string()
}

/// The same error as `toml` renders it, quoting the whole offending line.
fn toml_error(src: &str) -> String {
    let err = toml::from_str::<SchemaSpec>(src).unwrap_err();
    format!("schema TOML parse error: {err}")
}

#[test]
fn short_toml_errors_read_as_toml_renders_them() {
    for src in [
        "",
        "id = \"y\"\n",
        "name = \"x\"\nid = \"x\"\nfoo = = 1\n",
        "name = \"x\"\nid = \"x\"\nname = \"z\"\n",
        "name = \"x\"\nid = \"x\"\r\nendian = \"middle\"\r\n",
        "name = \"\u{e9}t\u{e9}\"\nid = \"x\"\nendian = \"\u{e9}\" 1\n",
        "name = \"x\"\nid = \"unterminated",
        "name = \"x\"\nid = \"x\"\nmore = \"\"\"\n",
        "name = \"x\"\nid = \"x\"\n[[fields]]\nname = \"A\"\nkind = \"u9\"\n",
        "name = \"x\"\nid = \"x\"\n[[fields]]\nkind = \"u8\"\n",
        "name = \"x\"\nid = \"x\"\n[[fields]]\nname = \"A\"\nkind = \"u8\"\n\
         bits = [ { name = \"b\", offset = 300, width = 1 } ]\n",
    ] {
        assert_eq!(from_toml_error(src), toml_error(src), "{src:?}");
    }
}

#[test]
fn toml_errors_quote_at_most_200_characters_of_a_long_line() {
    let long = "a".repeat(1 << 20);
    // The error near the end of a line, at its start, and in its middle.
    let pad = vec!["1"; 1 << 18].join(", ");
    let cases = [
        (
            format!("name = \"x\"\nid = \"x\"\npad = \"{long}\" x\n"),
            "...",
            "",
        ),
        (
            format!("name = \"x\"\nid = \"x\"\npad x = \"{long}\"\n"),
            "",
            "...",
        ),
        (
            format!("name = \"x\"\nid = \"x\"\npad = [{pad}, x, {pad}]\n"),
            "...",
            "...",
        ),
    ];
    for (src, before, after) in cases {
        let err = from_toml_error(&src);
        assert!(err.len() < 1024, "{} bytes", err.len());
        // The same line, column and message as `toml` gives.
        let full = toml_error(&src);
        assert_eq!(err.lines().next(), full.lines().next());
        assert!(err.lines().next().unwrap().contains("at line 3, column"));
        assert_eq!(err.lines().last(), full.lines().last());

        // Lines: the location, a gutter, the quote, the caret and the message.
        let lines: Vec<&str> = err.lines().collect();
        assert_eq!(lines.len(), 5, "{err}");
        let quote = lines[2].strip_prefix("3 | ").unwrap();
        assert_eq!(quote.chars().count(), before.len() + 200 + after.len());
        assert!(
            quote.starts_with(before) && quote.ends_with(after),
            "{quote}"
        );
        // The caret still points at the `x` the error is about.
        let caret = lines[3].find('^').unwrap();
        assert_eq!(lines[3][caret..].trim_end_matches('^'), "");
        assert_eq!(&lines[2][caret..=caret], "x", "{err}");
    }
}

/// A parse error on line 3 that quotes `quote` and has `highlight` carets from `column` (counted
/// from 1).
fn line_3_error(column: usize, quote: &str, highlight: usize, message: &str) -> String {
    format!(
        "schema TOML parse error: TOML parse error at line 3, column {column}\n  |\n3 | {quote}\n\
         \x20 |{}{}\n{message}\n",
        " ".repeat(column),
        "^".repeat(highlight)
    )
}

#[test]
fn toml_errors_at_multibyte_characters_count_columns_in_characters() {
    // `toml` gives the column in bytes for an error at a multibyte character, and the highlight
    // in bytes, so its caret lands past the character and its highlight runs on. Both count
    // characters here.
    let unexpected = "unexpected key or value, expected newline, `#`";
    let cases = [
        (
            "pad = \"\u{e9}\u{e9}\" \u{e9} = 1",
            line_3_error(12, "pad = \"\u{e9}\u{e9}\" \u{e9} = 1", 1, unexpected),
        ),
        (
            "pad = \"\u{1F600}\" \u{1F600} = 1",
            line_3_error(11, "pad = \"\u{1F600}\" \u{1F600} = 1", 1, unexpected),
        ),
        (
            "endian = 1 \u{e9}",
            line_3_error(
                10,
                "endian = 1 \u{e9}",
                3,
                "string values must be quoted, expected literal string",
            ),
        ),
        (
            "\u{e9}\u{1F600} = 1",
            line_3_error(
                1,
                "\u{e9}\u{1F600} = 1",
                2,
                "invalid unquoted key, expected letters, numbers, `-`, `_`",
            ),
        ),
    ];
    for (line, expected) in cases {
        let src = format!("name = \"\u{e9}t\u{e9}\"\nid = \"x\"\n{line}\n");
        assert_eq!(from_toml_error(&src), expected, "{src:?}");
    }
}

#[test]
fn toml_errors_at_multibyte_characters_of_a_long_line_point_at_them() {
    // A 2-byte and a 4-byte character at the error, with 65,536 more of them before or after it
    // on the same line. Counting the column in bytes would put the caret tens of thousands of
    // characters past the quoted part of the line.
    for ch in ['\u{e9}', '\u{1F600}'] {
        let run: String = std::iter::repeat_n(ch, 1 << 16).collect();
        let list = vec![format!("\"{ch}\""); 1 << 14].join(", ");
        // The error near the end of a line, in its middle, and at its start.
        let cases = [
            (format!("pad = \"{run}\" "), " = 1".to_owned(), "...", ""),
            (
                format!("pad = [{list}, "),
                format!(", {list}]"),
                "...",
                "...",
            ),
            (String::new(), format!(" = \"{run}\""), "", "..."),
        ];
        for (prefix, suffix, before, after) in cases {
            let src = format!("name = \"x\"\nid = \"x\"\n{prefix}{ch}{suffix}\n");
            let err = from_toml_error(&src);
            assert!(err.len() < 1536, "{} bytes", err.len());
            let lines: Vec<&str> = err.lines().collect();
            assert_eq!(lines.len(), 5, "{err}");
            let column = prefix.chars().count() + 1;
            assert!(
                lines[0].ends_with(&format!(" at line 3, column {column}")),
                "{}",
                lines[0]
            );
            assert_eq!(err.lines().last(), toml_error(&src).lines().last());

            let quote = lines[2].strip_prefix("3 | ").unwrap();
            assert_eq!(quote.chars().count(), before.len() + 200 + after.len());
            assert!(
                quote.starts_with(before) && quote.ends_with(after),
                "{quote}"
            );
            // The caret line ends at most one past the quote, and its caret is under `ch`.
            assert!(
                lines[3].chars().count() <= lines[2].chars().count() + 1,
                "{err}"
            );
            let caret = lines[3].chars().position(|c| c == '^').unwrap();
            assert_eq!(lines[2].chars().nth(caret), Some(ch), "{err}");
            assert!(lines[3].chars().skip(caret).all(|c| c == '^'), "{err}");
        }
    }
}

#[test]
fn long_values_named_in_errors_are_quoted_in_part() {
    // A message naming a 1 MiB value keeps its start and its end, with what it expected.
    let kind = "k".repeat(1 << 20);
    let src = format!("name = \"x\"\nid = \"x\"\n[[fields]]\nname = \"A\"\nkind = \"{kind}\"\n");
    let err = from_toml_error(&src);
    assert!(err.len() < 1024, "{} bytes", err.len());
    assert!(err.contains("at line 5, column 8"), "{err}");
    let message = err.lines().last().unwrap();
    assert!(message.starts_with("unknown variant `kkk"), "{message}");
    assert!(message.contains("k...k"), "{message}");
    assert!(
        message.ends_with("`struct`, `array`, `switch`"),
        "{message}"
    );

    // Validation errors quote the start of a bad magic or extension.
    let err = from_toml_error(&format!(
        "name = \"x\"\nid = \"x\"\nmagic = {{ hex = \"{}\" }}\n",
        "z".repeat(2000)
    ));
    assert_eq!(
        err,
        format!(
            "invalid schema: invalid magic hex '{}...': invalid hex pattern: unexpected character 'z'",
            "z".repeat(32)
        )
    );
    let err = from_toml_error(&format!(
        "name = \"x\"\nid = \"x\"\nextensions = [\"a {}\"]\n",
        "e".repeat(1 << 20)
    ));
    assert_eq!(
        err,
        format!(
            "invalid schema: invalid schema extension 'a {}...'",
            "e".repeat(30)
        )
    );
}
