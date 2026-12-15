#![forbid(unsafe_code)]

use std::env;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return;
    }

    let manifest_dir =
        PathBuf::from(env::var_os("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
    let win_pkg = manifest_dir
        .join("..")
        .join("..")
        .join("packaging")
        .join("windows");
    let rc_path = win_pkg.join("nybble.rc");
    let ico_path = win_pkg.join("..").join("icons").join("nybble.ico");

    println!("cargo:rerun-if-changed={}", rc_path.display());
    println!("cargo:rerun-if-changed={}", ico_path.display());

    if !rc_path.is_file() {
        println!(
            "cargo:warning=Windows resource script missing at {}; skipping embedding",
            rc_path.display()
        );
        return;
    }

    let out_dir = PathBuf::from(env::var_os("OUT_DIR").expect("OUT_DIR"));
    let arch = match env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86") => "x86",
        _ => "x64",
    };

    if let Some(rc_exe) = find_rc_exe(arch) {
        let res_path = out_dir.join("nybble.res");
        let status = Command::new(&rc_exe)
            .current_dir(&win_pkg)
            .arg("/nologo")
            .arg("/I")
            .arg(&win_pkg)
            .arg("/fo")
            .arg(&res_path)
            .arg(&rc_path)
            .status();
        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bin=nybble={}", res_path.display());
            }
            Ok(s) => {
                println!("cargo:warning=rc.exe exited with {s}; skipping nybble.rc embedding");
            }
            Err(err) => {
                println!("cargo:warning=Failed to invoke rc.exe: {err}");
            }
        }
        return;
    }

    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("gnu")
        && let Some(windres) = find_in_path("windres").or_else(|| find_in_path("windres.exe"))
    {
        let obj_path = out_dir.join("nybble.o");
        let status = Command::new(&windres)
            .current_dir(&win_pkg)
            .arg("-I")
            .arg(&win_pkg)
            .arg(&rc_path)
            .arg(&obj_path)
            .status();
        match status {
            Ok(s) if s.success() => {
                println!("cargo:rustc-link-arg-bin=nybble={}", obj_path.display());
            }
            Ok(s) => {
                println!("cargo:warning=windres exited with {s}; skipping nybble.rc embedding");
            }
            Err(err) => {
                println!("cargo:warning=Failed to invoke windres: {err}");
            }
        }
        return;
    }

    println!(
        "cargo:warning=Windows resource compiler not found; skipping nybble.rc icon/version embedding"
    );
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_rc_exe(arch: &str) -> Option<PathBuf> {
    if let Some(p) = find_in_path("rc.exe") {
        return Some(p);
    }

    let pf86 = env::var_os("ProgramFiles(x86)").or_else(|| env::var_os("ProgramFiles"))?;
    let bin_root = Path::new(&pf86).join("Windows Kits").join("10").join("bin");
    let entries = std::fs::read_dir(&bin_root).ok()?;

    let mut versions: Vec<(Vec<u64>, PathBuf)> = entries
        .filter_map(|e| e.ok())
        .filter_map(|e| {
            let path = e.path();
            let candidate = path.join(arch).join("rc.exe");
            if !candidate.is_file() {
                return None;
            }
            let ver_parts: Vec<u64> = e
                .file_name()
                .to_string_lossy()
                .split('.')
                .filter_map(|part| part.parse::<u64>().ok())
                .collect();
            Some((ver_parts, candidate))
        })
        .collect();

    versions.sort_by(|a, b| b.0.cmp(&a.0));
    versions.into_iter().next().map(|(_, p)| p)
}
