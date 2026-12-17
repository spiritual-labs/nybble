//! Runs the `nybble` binary with an empty config dir to check that the schemas in the
//! workspace `schemas/` directory are compiled in and used with no configuration.

use std::path::Path;
use std::process::Command;

/// Runs `nybble inspect [--json] <file>` with `NYBBLE_CONFIG_DIR` set to `config_dir`.
fn inspect(config_dir: &Path, file: &Path, json: bool) -> String {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_nybble"));
    cmd.arg("inspect");
    if json {
        cmd.arg("--json");
    }
    let out = cmd
        .arg(file)
        .env("NYBBLE_CONFIG_DIR", config_dir)
        .output()
        .expect("failed to run nybble");
    assert!(
        out.status.success(),
        "nybble inspect {} failed: {}",
        file.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8(out.stdout).expect("inspect output is UTF-8")
}

/// A 64x32 RGBA QOI image: header, one QOI_OP_RGBA pixel and the end marker.
fn qoi_sample() -> Vec<u8> {
    let mut qoi = b"qoif".to_vec();
    qoi.extend_from_slice(&64u32.to_be_bytes());
    qoi.extend_from_slice(&32u32.to_be_bytes());
    qoi.extend_from_slice(&[4, 0]);
    qoi.extend_from_slice(&[0xFE, 0x10, 0x20, 0x30]);
    qoi.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 1]);
    qoi
}

/// A 1x1 24-bit uncompressed BMP.
fn bmp_sample() -> Vec<u8> {
    let pixel_row = [0x00, 0x00, 0xFF, 0x00]; // BGR plus padding to 4 bytes
    let mut dib = Vec::new();
    dib.extend_from_slice(&40u32.to_le_bytes()); // header size
    dib.extend_from_slice(&1i32.to_le_bytes()); // width
    dib.extend_from_slice(&1i32.to_le_bytes()); // height
    dib.extend_from_slice(&1u16.to_le_bytes()); // planes
    dib.extend_from_slice(&24u16.to_le_bytes()); // bits per pixel
    dib.extend_from_slice(&0u32.to_le_bytes()); // BI_RGB
    dib.extend_from_slice(&(pixel_row.len() as u32).to_le_bytes());
    dib.extend_from_slice(&2835i32.to_le_bytes());
    dib.extend_from_slice(&2835i32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    dib.extend_from_slice(&0u32.to_le_bytes());
    let pixel_offset = 14 + dib.len() as u32;
    let file_size = pixel_offset + pixel_row.len() as u32;
    let mut bmp = b"BM".to_vec();
    bmp.extend_from_slice(&file_size.to_le_bytes());
    bmp.extend_from_slice(&0u32.to_le_bytes()); // reserved
    bmp.extend_from_slice(&pixel_offset.to_le_bytes());
    bmp.extend_from_slice(&dib);
    bmp.extend_from_slice(&pixel_row);
    bmp
}

#[test]
fn qoi_and_bmp_parse_with_an_empty_config_dir() {
    let config_dir = tempfile::tempdir().unwrap();
    let data_dir = tempfile::tempdir().unwrap();
    let qoi_path = data_dir.path().join("sample.qoi");
    let bmp_path = data_dir.path().join("sample.bmp");
    std::fs::write(&qoi_path, qoi_sample()).unwrap();
    std::fs::write(&bmp_path, bmp_sample()).unwrap();

    let qoi = inspect(config_dir.path(), &qoi_path, false);
    assert!(qoi.contains("Format: QOI Image (custom)"), "{qoi}");
    assert!(qoi.contains("Schema: qoi (built-in)"), "{qoi}");
    assert!(qoi.contains("Width: 64"), "{qoi}");
    assert!(qoi.contains("Height: 32"), "{qoi}");

    let bmp = inspect(config_dir.path(), &bmp_path, false);
    assert!(
        bmp.contains("Format: Windows Bitmap (BMP) (custom)"),
        "{bmp}"
    );
    assert!(bmp.contains("Schema: bmp (built-in)"), "{bmp}");
    assert!(bmp.contains("Signature: \"BM\""), "{bmp}");

    let bmp_json = inspect(config_dir.path(), &bmp_path, true);
    assert!(
        bmp_json.contains("\"format\":\"Windows Bitmap (BMP)\""),
        "{bmp_json}"
    );
    assert!(
        bmp_json.contains("\"schema\":{\"id\":\"bmp\",\"source\":\"built-in\"}"),
        "{bmp_json}"
    );

    // The config dir is only read, never populated.
    assert_eq!(std::fs::read_dir(config_dir.path()).unwrap().count(), 0);
}

#[test]
fn a_user_schema_in_the_config_dir_replaces_the_builtin_with_the_same_id() {
    let config_dir = tempfile::tempdir().unwrap();
    let schemas_dir = config_dir.path().join("schemas");
    std::fs::create_dir(&schemas_dir).unwrap();
    std::fs::write(
        schemas_dir.join("qoi.toml"),
        "name = \"My QOI\"\nid = \"qoi\"\n[[magics]]\noffset = 0\nhex = \"71 6F 69 66\"\n[[fields]]\nname = \"Magic\"\nkind = \"u32\"\n",
    )
    .unwrap();
    let data_dir = tempfile::tempdir().unwrap();
    let qoi_path = data_dir.path().join("sample.qoi");
    std::fs::write(&qoi_path, qoi_sample()).unwrap();

    let qoi = inspect(config_dir.path(), &qoi_path, false);
    assert!(qoi.contains("Format: My QOI (custom)"), "{qoi}");
    assert!(qoi.contains("Schema: qoi (user)"), "{qoi}");
}
