//! Declarative `.toml` schemas compiled into the binary.
//!
//! The sources are the files in the workspace `schemas/` directory, so every build
//! recognises those formats with no configuration. They are the lowest-precedence
//! schema layer:
//!
//! - [`append_builtin_schemas`] runs after the user and `--schema` schemas are loaded and
//!   skips every built-in whose `id` is already registered, so a schema with the same `id`
//!   replaces the built-in one. A schema loaded later with a built-in's `id` replaces it too.
//! - Built-ins are registered as fallbacks ([`SchemaRegistry::register_fallback_toml`]), so
//!   auto-detection tries every user and `--schema` schema, by magic and then by extension,
//!   before any built-in. An extension-only user schema therefore still wins over a built-in
//!   whose magic matches the same file.
//! - No built-in schema sets `override_builtin`, so they never take a file away from a
//!   built-in Rust parser.

use std::sync::Arc;

use nybble_formats::{SchemaRegistry, SchemaSpec};

macro_rules! embed_schemas {
    ($($file:literal),+ $(,)?) => {
        /// TOML sources of every schema in the workspace `schemas/` directory, in file-name
        /// order. A test fails if a file is added there without being listed here.
        pub const BUILTIN_SCHEMAS: &[&str] =
            &[$(include_str!(concat!("../../../schemas/", $file))),+];

        /// File names of [`BUILTIN_SCHEMAS`], in the same order.
        #[cfg(test)]
        const BUILTIN_SCHEMA_FILES: &[&str] = &[$($file),+];
    };
}

embed_schemas![
    "bmp.toml",
    "dds.toml",
    "flac.toml",
    "ico.toml",
    "mbr.toml",
    "midi.toml",
    "nes.toml",
    "ogg.toml",
    "qoi.toml",
    "tga.toml",
    "uf2.toml",
];

/// Registers each built-in schema whose `id` is not registered yet as a fallback of
/// `registry`, and returns the registered schemas.
///
/// Call it after loading user and `--schema` schemas. The returned `Arc`s are the ones the
/// registry holds; pass them to [`is_builtin`] to tell built-in matches apart.
pub fn append_builtin_schemas(registry: &mut SchemaRegistry) -> Vec<Arc<SchemaSpec>> {
    // The sources are fixed at compile time and a test parses every one of them, so the
    // parse cannot fail in a tested build; skip rather than abort if one ever does.
    BUILTIN_SCHEMAS
        .iter()
        .filter_map(|source| registry.register_fallback_toml(source).ok().flatten())
        .collect()
}

/// Returns `true` if `spec` is one of the `builtins` returned by [`append_builtin_schemas`].
///
/// Compares by identity, so a schema that later replaced a built-in with the same `id` is
/// not reported as built-in.
pub fn is_builtin(builtins: &[Arc<SchemaSpec>], spec: &Arc<SchemaSpec>) -> bool {
    builtins.iter().any(|b| Arc::ptr_eq(b, spec))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::Path;

    use nybble_core::SliceSource;
    use nybble_formats::{SchemaRegistry, SchemaSpec};

    use super::{BUILTIN_SCHEMA_FILES, BUILTIN_SCHEMAS, append_builtin_schemas, is_builtin};

    fn schemas_dir() -> std::path::PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../schemas")
    }

    #[test]
    fn embedded_list_matches_the_schemas_directory_exactly() {
        let mut on_disk: Vec<String> = std::fs::read_dir(schemas_dir())
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .filter(|path| {
                path.is_file()
                    && path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("toml"))
            })
            .map(|path| path.file_name().unwrap().to_string_lossy().into_owned())
            .collect();
        on_disk.sort();
        assert_eq!(
            BUILTIN_SCHEMA_FILES, on_disk,
            "embed_schemas! in builtin_schemas.rs must list every schemas/*.toml file, sorted"
        );
        assert_eq!(BUILTIN_SCHEMAS.len(), BUILTIN_SCHEMA_FILES.len());
        for (file_name, source) in BUILTIN_SCHEMA_FILES.iter().zip(BUILTIN_SCHEMAS) {
            let on_disk = std::fs::read_to_string(schemas_dir().join(file_name)).unwrap();
            assert_eq!(
                *source, on_disk,
                "embedded {file_name} differs from the file"
            );
        }
    }

    #[test]
    fn builtin_schemas_parse_with_unique_ids_and_never_override_builtin_parsers() {
        let mut ids = BTreeSet::new();
        for (file_name, source) in BUILTIN_SCHEMA_FILES.iter().zip(BUILTIN_SCHEMAS) {
            let spec = SchemaSpec::from_toml(source)
                .unwrap_or_else(|e| panic!("{file_name} does not parse: {e}"));
            assert!(ids.insert(spec.id.clone()), "duplicate id {}", spec.id);
            assert!(
                !spec.override_builtin,
                "{file_name} sets override_builtin and would take files away from a built-in parser"
            );
        }

        let mut registry = SchemaRegistry::new();
        let appended = append_builtin_schemas(&mut registry);
        assert_eq!(appended.len(), BUILTIN_SCHEMAS.len());
        assert_eq!(registry.schemas().len(), BUILTIN_SCHEMAS.len());
        assert!(
            registry
                .schemas()
                .iter()
                .all(|spec| is_builtin(&appended, spec))
        );
    }

    #[test]
    fn builtin_bmp_schema_needs_zero_reserved_fields() {
        let mut registry = SchemaRegistry::new();
        append_builtin_schemas(&mut registry);
        let bitmap = SliceSource::from(b"BM\x3A\x00\x00\x00\x00\x00\x00\x00".to_vec());
        assert_eq!(registry.find_matching(&bitmap).unwrap().id, "bmp");
        // Text that happens to start with "BM" is not a bitmap.
        let notes = SliceSource::from(b"BMW owners club meeting notes".to_vec());
        assert!(
            registry
                .find_matching(&notes)
                .is_none_or(|spec| spec.id != "bmp")
        );
    }

    #[test]
    fn loaded_schemas_replace_builtins_by_id_and_are_matched_first() {
        let mut registry = SchemaRegistry::new();
        // Same id as the built-in QOI schema: replaces it.
        let user_qoi = registry
            .register_toml(
                "name = \"My QOI\"\nid = \"qoi\"\n[[magics]]\noffset = 0\nhex = \"71 6F 69 66\"\n[[fields]]\nname = \"Magic\"\nkind = \"u32\"\n",
            )
            .unwrap();
        // Different id, same magic as the built-in BMP schema: still matched first.
        let user_bmp = registry
            .register_toml(
                "name = \"My BMP\"\nid = \"my-bmp\"\n[[magics]]\noffset = 0\nhex = \"42 4D\"\n[[fields]]\nname = \"Magic\"\nkind = \"u16\"\n",
            )
            .unwrap();
        // Extension-only: still matched before the built-in ICO schema's magic.
        let user_icon = registry
            .register_toml(
                "name = \"My Icon\"\nid = \"my-icon\"\nextensions = [\"ico\"]\n[[fields]]\nname = \"Word\"\nkind = \"u16\"\n",
            )
            .unwrap();
        let builtins = append_builtin_schemas(&mut registry);

        assert_eq!(builtins.len(), BUILTIN_SCHEMAS.len() - 1);
        assert!(builtins.iter().all(|b| b.id != "qoi"));
        let qoi = registry.find_by_id("qoi").unwrap();
        assert_eq!(qoi.name, "My QOI");
        assert!(!is_builtin(&builtins, &qoi));

        // A header the built-in BMP schema matches too (zero reserved fields).
        let bmp_file = SliceSource::from(b"BM\x3A\x00\x00\x00\x00\x00\x00\x00".to_vec());
        let matched = registry.find_matching(&bmp_file).unwrap();
        assert!(std::sync::Arc::ptr_eq(&matched, &user_bmp));
        assert!(!is_builtin(&builtins, &user_qoi));

        let ico_file = SliceSource::from(vec![0, 0, 1, 0, 1, 0, 16, 16]);
        let matched = registry
            .find_matching_for_path(&ico_file, Some(Path::new("app.ico")))
            .unwrap();
        assert!(std::sync::Arc::ptr_eq(&matched, &user_icon));
        let matched = registry
            .find_matching_for_path(&ico_file, Some(Path::new("app.bin")))
            .unwrap();
        assert_eq!(matched.id, "ico");
        assert!(is_builtin(&builtins, &matched));

        // The built-in BMP schema is still registered under its own id.
        let builtin_bmp = registry.find_by_id("bmp").unwrap();
        assert!(is_builtin(&builtins, &builtin_bmp));

        // Replacing a built-in later (e.g. a schema file opened in the GUI) drops the mark.
        registry
            .register_toml(
                "name = \"Other BMP\"\nid = \"bmp\"\n[[magics]]\noffset = 0\nhex = \"42 4D\"\n[[fields]]\nname = \"Magic\"\nkind = \"u16\"\n",
            )
            .unwrap();
        assert!(!is_builtin(&builtins, &registry.find_by_id("bmp").unwrap()));
    }
}
