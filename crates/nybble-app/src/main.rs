#![cfg_attr(
    all(not(debug_assertions), not(feature = "console")),
    windows_subsystem = "windows"
)]
#![forbid(unsafe_code)]
#![warn(clippy::all)]

mod app;
mod benchmark;
mod builtin_schemas;
mod cli;
mod cli_cmd;
mod config;
mod hex_grid;
mod histogram;
mod palette;
mod scrollbar;
mod theme;

use std::process::ExitCode;

use clap::Parser;
use nybble_formats::FormatKind;

use crate::app::{LaunchConfig, NybbleApp};
use crate::cli::{Cli, Command, parse_u64_arg};
use crate::cli_cmd::{DiffCliOptions, HashCrcOptions, SearchCliParams};

fn main() -> ExitCode {
    let args = Cli::parse();

    if let Some(cmd) = &args.command {
        let res = match cmd {
            Command::Inspect {
                file,
                json,
                schema,
                format,
                depth,
                export,
            } => cli_cmd::run_inspect(
                file,
                *json,
                schema.as_deref(),
                format.as_deref(),
                *depth,
                export.as_deref(),
            ),
            Command::Diff {
                left,
                right,
                mode,
                export,
                format,
                json,
                markdown,
                schema,
                attribute_sections,
                max_delta_bytes,
                diff_strings,
                min_string_len,
            } => cli_cmd::run_diff(
                left,
                right,
                mode,
                export.as_deref(),
                format.as_deref(),
                *json,
                DiffCliOptions {
                    markdown: *markdown,
                    schema: schema.clone(),
                    attribute_sections: *attribute_sections,
                    max_delta_bytes: *max_delta_bytes,
                    diff_strings: *diff_strings,
                    min_string_len: *min_string_len,
                },
            ),
            Command::Patch {
                base,
                patch,
                output,
                format,
            } => cli_cmd::run_patch(base, patch, output, format.as_deref()),
            Command::ValidateSchema { path } => cli_cmd::run_validate_schema(path),
            Command::Slice {
                file,
                offset,
                length,
                output,
            } => cli_cmd::run_slice(file, offset, length, output),
            Command::Split {
                file,
                chunk_size,
                out_dir,
                prefix,
            } => cli_cmd::run_split(file, chunk_size, out_dir, prefix.as_deref()),
            Command::Concat { inputs, output } => cli_cmd::run_concat(inputs, output),
            Command::Hash {
                file,
                offset,
                length,
                json,
                crc_preset,
                crc_width,
                crc_poly,
                crc_init,
                crc_xorout,
                crc_refin,
                crc_refout,
            } => cli_cmd::run_hash(
                file,
                offset.as_deref(),
                length.as_deref(),
                *json,
                &HashCrcOptions {
                    preset: crc_preset.as_deref(),
                    width: *crc_width,
                    poly: crc_poly.as_deref(),
                    init: crc_init.as_deref(),
                    xorout: crc_xorout.as_deref(),
                    refin: *crc_refin,
                    refout: *crc_refout,
                },
            ),
            Command::Search {
                file,
                hex,
                utf8,
                utf16,
                regex,
                typed,
                value,
                endian,
                ignore_case,
                max,
                json,
            } => cli_cmd::run_search(
                file,
                SearchCliParams {
                    hex: hex.as_deref(),
                    utf8: utf8.as_deref(),
                    utf16: utf16.as_deref(),
                    regex: regex.as_deref(),
                    typed: typed.as_deref(),
                    value: value.as_deref(),
                    endian,
                    ignore_case: *ignore_case,
                    max: *max,
                    json: *json,
                },
            ),
            Command::Dump {
                file,
                offset,
                length,
                width,
                group,
                base_address,
                markdown,
                lowercase,
            } => cli_cmd::run_dump(
                file,
                offset.as_deref(),
                length.as_deref(),
                *width,
                *group,
                base_address.as_deref(),
                *markdown,
                *lowercase,
            ),
            Command::ImportKsy { input, output } => {
                cli_cmd::run_import_ksy(input, output.as_deref())
            }
            Command::Strings {
                file,
                min_len,
                ascii,
                utf16le,
                utf16be,
                max,
                json,
            } => cli_cmd::run_strings(file, *min_len, *ascii, *utf16le, *utf16be, *max, *json),
        };
        return match res {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("{}", cli_cmd::display_escape_multiline(&err));
                ExitCode::FAILURE
            }
        };
    }

    if let Some(schema_path) = &args.validate_schema {
        return match cli_cmd::run_validate_schema(schema_path) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("{}", cli_cmd::display_escape_multiline(&err));
                ExitCode::FAILURE
            }
        };
    }

    if args.headless_check {
        return match benchmark::run_headless_check() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("HEADLESS CHECK FAILED: {err}");
                ExitCode::FAILURE
            }
        };
    }

    if args.benchmark {
        return match benchmark::run_benchmarks() {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("BENCHMARK FAILED: {err}");
                ExitCode::FAILURE
            }
        };
    }

    let explicit_format = if let Some(fmt_raw) = &args.format {
        match FormatKind::from_cli_name(fmt_raw) {
            Some(fmt) => Some(fmt),
            None => {
                eprintln!(
                    "Unknown format '{}'; supported: {}",
                    fmt_raw,
                    FormatKind::supported_cli_names()
                );
                return ExitCode::FAILURE;
            }
        }
    } else {
        None
    };

    let base_address = if let Some(raw) = &args.base_address {
        match parse_u64_arg(raw) {
            Ok(v) => v,
            Err(err) => {
                eprintln!("Invalid --base-address: {err}");
                return ExitCode::FAILURE;
            }
        }
    } else {
        0
    };

    if let Some(off_raw) = &args.offset {
        let trimmed = off_raw.trim();
        let valid = if let Some(va_raw) = trimmed.strip_prefix('@') {
            parse_u64_arg(va_raw).and_then(|va| {
                if va < base_address {
                    Err(format!(
                        "virtual address 0x{va:X} is below base address 0x{base_address:X}"
                    ))
                } else {
                    Ok(va - base_address)
                }
            })
        } else {
            crate::cli::parse_offset(trimmed, 0, u64::MAX)
        };
        if let Err(err) = valid {
            eprintln!("Invalid --offset: {err}");
            return ExitCode::FAILURE;
        }
    }

    let config_dir = config::default_config_dir();
    let launch = LaunchConfig {
        files: args.files,
        offset: args.offset,
        read_only: args.read_only,
        watch: args.watch,
        bytes_per_row: args.bytes_per_row,
        byte_group: args.group,
        base_address,
        schema: args.schema,
        format: explicit_format,
        diff: args.diff,
        workspace: args.workspace,
        config_dir,
    };

    let result = iced::application(
        move || NybbleApp::boot(launch.clone()),
        NybbleApp::update,
        NybbleApp::view,
    )
    .title(NybbleApp::title)
    .theme(NybbleApp::theme)
    .subscription(NybbleApp::subscription)
    .window(main_window_settings())
    .run();

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("GUI error: {err}");
            ExitCode::FAILURE
        }
    }
}

/// Linux window application id: the X11 `WM_CLASS` and the Wayland `app_id`. It must match
/// the desktop entry's file name and `StartupWMClass` so that desktops associate the window
/// with the installed launcher and icon.
#[cfg(any(target_os = "linux", test))]
const LINUX_APP_ID: &str = "io.github.spiritual_labs.Nybble";

fn main_window_settings() -> iced::window::Settings {
    iced::window::Settings {
        size: iced::Size::new(1280.0, 820.0),
        min_size: Some(iced::Size::new(800.0, 520.0)),
        icon: app_window_icon(),
        exit_on_close_request: false,
        #[cfg(target_os = "linux")]
        platform_specific: iced::window::settings::PlatformSpecific {
            application_id: LINUX_APP_ID.to_owned(),
            ..Default::default()
        },
        ..iced::window::Settings::default()
    }
}

fn app_window_icon_rgba() -> Vec<u8> {
    const W: usize = 32;
    const H: usize = 32;
    let mut rgba = vec![0u8; W * H * 4];
    for y in 0..H {
        for x in 0..W {
            let fx = x as f32 + 0.5;
            let fy = y as f32 + 0.5;
            let dx = (fx - 16.0).abs() - 10.0;
            let dy = (fy - 16.0).abs() - 10.0;
            let dist = dx.max(0.0).hypot(dy.max(0.0)) + dx.max(dy).min(0.0) - 5.5;
            if dist > 0.0 {
                continue;
            }
            let px = if dist > -1.5 {
                [0x2E, 0x34, 0x40, 0xFF]
            } else if (6..15).contains(&x) && (6..15).contains(&y) {
                [0x88, 0xC0, 0xD0, 0xFF]
            } else if (17..26).contains(&x) && (6..15).contains(&y) {
                [0x5E, 0x81, 0xAC, 0xFF]
            } else if (6..15).contains(&x) && (17..26).contains(&y) {
                [0x3B, 0x42, 0x52, 0xFF]
            } else if (17..26).contains(&x) && (17..26).contains(&y) {
                [0xEB, 0xCB, 0x8B, 0xFF]
            } else {
                [0x14, 0x17, 0x1D, 0xFF]
            };
            let idx = (y * W + x) * 4;
            rgba[idx..idx + 4].copy_from_slice(&px);
        }
    }
    rgba
}

fn app_window_icon() -> Option<iced::window::Icon> {
    iced::window::icon::from_rgba(app_window_icon_rgba(), 32, 32).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_window_icon_renders_valid_32x32_rgba() {
        let rgba = app_window_icon_rgba();
        assert_eq!(rgba.len(), 32 * 32 * 4);
        assert_eq!(rgba[3], 0, "corner pixel (0, 0) must be transparent");

        let px = |x: usize, y: usize| -> [u8; 4] {
            let idx = (y * 32 + x) * 4;
            [rgba[idx], rgba[idx + 1], rgba[idx + 2], rgba[idx + 3]]
        };
        assert_eq!(px(10, 10), [0x88, 0xC0, 0xD0, 0xFF]);
        assert_eq!(px(20, 20), [0xEB, 0xCB, 0x8B, 0xFF]);
        assert!(app_window_icon().is_some());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn main_window_sets_the_linux_app_id() {
        let settings = main_window_settings();
        assert_eq!(settings.platform_specific.application_id, LINUX_APP_ID);
    }

    #[test]
    fn desktop_entry_matches_the_linux_app_id() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../packaging/linux")
            .join(format!("{LINUX_APP_ID}.desktop"));
        let entry = std::fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("cannot read {}: {e}", path.display()));
        let value = |key: &str| {
            entry
                .lines()
                .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
        };
        assert_eq!(value("StartupWMClass"), Some(LINUX_APP_ID));
        assert_eq!(value("Icon"), Some(LINUX_APP_ID));
        // Exactly one main category: desktop-file-validate only hints at a second one.
        assert_eq!(value("Categories"), Some("Development;"));
    }
}
