//! Runs the `nybble` binary with a file on its standard input, given as `-`.

use std::io::Write;
use std::path::Path;
use std::process::{Command, Output, Stdio};

/// Runs `nybble <args>` with `stdin` on its standard input.
fn nybble(args: &[&str], dir: &Path, stdin: &[u8]) -> Output {
    let mut child = Command::new(env!("CARGO_BIN_EXE_nybble"))
        .args(args)
        .current_dir(dir)
        .env("NYBBLE_CONFIG_DIR", dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to run nybble");
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

#[test]
fn diff_and_patch_read_a_file_from_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let (old, new) = (b"FIRMWARE-1", b"FIRMWARE-2");
    std::fs::write(dir.path().join("new.bin"), new).unwrap();

    let same = ["diff", "-", "new.bin", "--max-delta-bytes", "0"];
    assert!(nybble(&same, dir.path(), new).status.success());

    let changed = nybble(
        &[&same[..], &["--export", "fix.bps"]].concat(),
        dir.path(),
        old,
    );
    assert!(!changed.status.success());
    let stdout = String::from_utf8(changed.stdout).unwrap();
    assert!(
        stdout.contains("different (1 differing byte(s)"),
        "{stdout}"
    );

    let patch = ["patch", "-", "fix.bps", "-o", "patched.bin"];
    assert!(nybble(&patch, dir.path(), old).status.success());
    assert_eq!(std::fs::read(dir.path().join("patched.bin")).unwrap(), new);
}

#[cfg(target_os = "linux")]
#[test]
fn proc_files_are_read_although_they_report_no_length() {
    let dir = tempfile::tempdir().unwrap();
    let out = nybble(&["hash", "/proc/version", "--json"], dir.path(), b"");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let len = std::fs::read("/proc/version").unwrap().len();
    assert!(stdout.contains(&format!("\"length\":{len},")), "{stdout}");
}

#[test]
fn diff_refuses_to_read_both_files_from_stdin() {
    let dir = tempfile::tempdir().unwrap();
    let out = nybble(&["diff", "-", "-"], dir.path(), b"");
    assert!(!out.status.success());
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("only one of the two files"), "{stderr}");
}
