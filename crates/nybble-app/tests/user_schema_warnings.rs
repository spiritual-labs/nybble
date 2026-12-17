//! Runs the `nybble` binary with a user schema folder that holds a schema that fails to load,
//! to check that the CLI warns about it instead of skipping it without a word.

use std::path::Path;
use std::process::{Command, Output};

fn nybble(config_dir: &Path, args: &[&std::ffi::OsStr]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_nybble"))
        .args(args)
        .env("NYBBLE_CONFIG_DIR", config_dir)
        .output()
        .expect("failed to run nybble")
}

#[test]
fn inspect_and_diff_warn_once_about_user_schemas_that_fail_to_load() {
    let config_dir = tempfile::tempdir().unwrap();
    let schemas = config_dir.path().join("schemas");
    std::fs::create_dir_all(&schemas).unwrap();
    // A control character in the quoted line must reach the terminal escaped.
    std::fs::write(schemas.join("broken.toml"), "not valid = toml [\x1b[2J\n").unwrap();
    let data = tempfile::tempdir().unwrap();
    let left = data.path().join("left.bin");
    let right = data.path().join("right.bin");
    std::fs::write(&left, [0u8; 32]).unwrap();
    std::fs::write(&right, [1u8; 32]).unwrap();

    let inspect = nybble(config_dir.path(), &["inspect".as_ref(), left.as_os_str()]);
    assert!(inspect.status.success());
    let stderr = String::from_utf8(inspect.stderr).unwrap();
    assert_eq!(
        stderr.matches("warning: user schema not loaded: ").count(),
        1,
        "{stderr}"
    );
    assert!(
        stderr.contains("broken.toml: schema TOML parse error"),
        "{stderr}"
    );
    assert!(
        !stderr.contains('\x1b') && stderr.contains("\\u{1b}"),
        "{stderr}"
    );

    // diff reads the user schema folder for each of its two files: one warning all the same.
    let diff = nybble(
        config_dir.path(),
        &[
            "diff".as_ref(),
            left.as_os_str(),
            right.as_os_str(),
            "--attribute-sections".as_ref(),
            "--diff-strings".as_ref(),
        ],
    );
    let stderr = String::from_utf8(diff.stderr).unwrap();
    assert_eq!(
        stderr.matches("warning: user schema not loaded: ").count(),
        1,
        "{stderr}"
    );
}
