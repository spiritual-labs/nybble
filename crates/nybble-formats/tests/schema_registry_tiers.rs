//! `SchemaRegistry` fallback tier: schemas registered with `register_fallback_toml` are
//! matched only after every other schema, and never shadow a schema with the same `id`.

use std::path::Path;
use std::sync::Arc;

use nybble_core::SliceSource;
use nybble_formats::{ParseLimits, ParsedDocument, SchemaRegistry};

const ICO_MAGIC_FALLBACK: &str = r#"
name = "Fallback ICO"
id = "ico"
[[magics]]
offset = 0
hex = "00 00 01 00"
[[fields]]
name = "Reserved"
kind = "u16"
"#;

const ICON_EXTENSION_ONLY: &str = r#"
name = "My Icon"
id = "my-icon"
extensions = ["ico"]
[[fields]]
name = "Word"
kind = "u16"
"#;

const SAVE_EXTENSION_ONLY: &str = r#"
name = "Game Save"
id = "game-save"
extensions = ["sav"]
[[fields]]
name = "Level"
kind = "u16"
"#;

const MBR_MAGIC_FALLBACK: &str = r#"
name = "Fallback MBR"
id = "mbr"
[[magics]]
offset = 510
hex = "55 AA"
[[fields]]
name = "Boot"
kind = "u8"
"#;

fn ids(registry: &SchemaRegistry) -> Vec<&str> {
    registry.schemas().iter().map(|s| s.id.as_str()).collect()
}

#[test]
fn extension_only_schemas_win_over_fallback_magic_schemas() {
    let mut registry = SchemaRegistry::new();
    registry.register_toml(ICON_EXTENSION_ONLY).unwrap();
    registry.register_toml(SAVE_EXTENSION_ONLY).unwrap();
    let ico = registry
        .register_fallback_toml(ICO_MAGIC_FALLBACK)
        .unwrap()
        .unwrap();
    registry
        .register_fallback_toml(MBR_MAGIC_FALLBACK)
        .unwrap()
        .unwrap();

    let icon_bytes = SliceSource::from(vec![0, 0, 1, 0, 1, 0, 16, 16]);
    let matched = |path: &str| {
        registry
            .find_matching_for_path(&icon_bytes, Some(Path::new(path)))
            .map(|s| s.id.clone())
    };
    assert_eq!(matched("app.ico").as_deref(), Some("my-icon"));
    // Without a matching extension the fallback's magic still applies.
    assert_eq!(matched("app.bin").as_deref(), Some("ico"));
    assert!(Arc::ptr_eq(
        &registry.find_matching(&icon_bytes).unwrap(),
        &ico
    ));

    // A save file that happens to end its first sector with 55 AA stays a save file.
    let mut save = vec![0u8; 512];
    save[0] = 7;
    save[510] = 0x55;
    save[511] = 0xAA;
    let save = SliceSource::from(save);
    let parsed = ParsedDocument::parse_with_schemas_for_path(
        &save,
        Some(Path::new("slot1.sav")),
        ParseLimits::default(),
        &registry,
    );
    assert_eq!(parsed.format_label, "Game Save");
    let parsed = ParsedDocument::parse_with_schemas_for_path(
        &save,
        Some(Path::new("disk.img")),
        ParseLimits::default(),
        &registry,
    );
    assert_eq!(parsed.format_label, "Fallback MBR");
}

#[test]
fn magic_schemas_win_over_fallbacks_with_the_same_magic() {
    let mut registry = SchemaRegistry::new();
    registry.register_fallback_toml(ICO_MAGIC_FALLBACK).unwrap();
    // Registered after the fallback, still matched before it.
    registry
        .register_toml(
            "name = \"My ICO\"\nid = \"my-ico\"\n[[magics]]\noffset = 0\nhex = \"00 00 01 00\"\n[[fields]]\nname = \"W\"\nkind = \"u16\"\n",
        )
        .unwrap();
    assert_eq!(ids(&registry), ["my-ico", "ico"]);
    let icon_bytes = SliceSource::from(vec![0, 0, 1, 0, 1, 0]);
    assert_eq!(
        registry.find_matching(&icon_bytes).map(|s| s.id.clone()),
        Some("my-ico".to_owned())
    );
}

#[test]
fn fallbacks_never_replace_a_registered_id_and_are_replaced_by_later_schemas() {
    let mut registry = SchemaRegistry::new();
    let user_ico = registry
        .register_toml(&ICO_MAGIC_FALLBACK.replace("Fallback ICO", "User ICO"))
        .unwrap();
    assert!(
        registry
            .register_fallback_toml(ICO_MAGIC_FALLBACK)
            .unwrap()
            .is_none()
    );
    assert_eq!(ids(&registry), ["ico"]);
    assert!(Arc::ptr_eq(&registry.find_by_id("ico").unwrap(), &user_ico));

    // A schema registered later with a fallback's id replaces it and joins the other tier.
    registry.register_fallback_toml(MBR_MAGIC_FALLBACK).unwrap();
    registry.register_toml(SAVE_EXTENSION_ONLY).unwrap();
    assert_eq!(ids(&registry), ["ico", "game-save", "mbr"]);
    let user_mbr = registry
        .register_toml(&MBR_MAGIC_FALLBACK.replace("Fallback MBR", "User MBR"))
        .unwrap();
    assert_eq!(ids(&registry), ["ico", "game-save", "mbr"]);
    assert!(Arc::ptr_eq(&registry.find_by_id("mbr").unwrap(), &user_mbr));
    registry
        .register_fallback_toml(ICON_EXTENSION_ONLY)
        .unwrap();
    registry
        .register_toml(&SAVE_EXTENSION_ONLY.replace("game-save", "other-save"))
        .unwrap();
    assert_eq!(
        ids(&registry),
        ["ico", "game-save", "mbr", "other-save", "my-icon"]
    );

    // Same-tier replacement keeps the position, as before fallbacks existed.
    registry
        .register_toml(&SAVE_EXTENSION_ONLY.replace("Game Save", "Game Save v2"))
        .unwrap();
    assert_eq!(
        ids(&registry),
        ["ico", "game-save", "mbr", "other-save", "my-icon"]
    );

    registry.clear();
    assert!(registry.is_empty());
    registry.register_fallback_toml(ICO_MAGIC_FALLBACK).unwrap();
    registry.register_toml(ICON_EXTENSION_ONLY).unwrap();
    assert_eq!(ids(&registry), ["my-icon", "ico"]);
}

#[test]
fn override_schemas_follow_the_same_tiers() {
    let mut registry = SchemaRegistry::new();
    registry
        .register_fallback_toml(
            &ICO_MAGIC_FALLBACK.replace("id = \"ico\"", "id = \"ico\"\noverride_builtin = true"),
        )
        .unwrap();
    registry
        .register_toml(&ICON_EXTENSION_ONLY.replace(
            "id = \"my-icon\"",
            "id = \"my-icon\"\noverride_builtin = true",
        ))
        .unwrap();
    let icon_bytes = SliceSource::from(vec![0, 0, 1, 0, 1, 0]);
    let matched = |path: &str| {
        registry
            .find_override_matching(&icon_bytes, Some(Path::new(path)))
            .map(|s| s.id.clone())
    };
    assert_eq!(matched("app.ico").as_deref(), Some("my-icon"));
    assert_eq!(matched("app.bin").as_deref(), Some("ico"));
}
